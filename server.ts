import 'dotenv/config';
import fs from 'node:fs';
import path from 'node:path';
import cookieParser from 'cookie-parser';
import express, { type NextFunction, type Request, type Response } from 'express';
import { createServer as createViteServer } from 'vite';
import { z } from 'zod';
import {
  endGiveawayViaBot,
  getActiveBotClient,
  postGiveawayViaBot,
  refreshStorefrontPanelViaBot,
  rerollGiveawayViaBot,
  startDiscordBot,
} from './bot/index.ts';
import { parseDurationToSeconds } from './bot/utils/giveawayHelpers.ts';
import { syncSlashCommandsViaRest } from './bot/utils/registerCommands.ts';
import { DEFAULT_GUILD_ID, getBannersDir, getDatabasePath, getDb } from './db/index.ts';
import {
  adjustMemberInvitesAtomic,
  claimLocalOwnerCredential,
  createGiveaway,
  createProduct,
  deleteProduct,
  getDashboardSummary,
  getGuildSettings,
  getProductById,
  hasLocalOwnerCredential,
  listActiveVoiceSessions,
  listGiveaways,
  listGuildInvites,
  listInviteAttributions,
  listInviteEvents,
  listMembers,
  listOrders,
  listProducts,
  listTransfers,
  updateGuildSettings,
  updateProduct,
  verifyLocalOwnerCredential,
} from './db/repository.ts';
import {
  SESSION_COOKIE_NAME,
  STATE_COOKIE_NAME,
  consumeOAuthState,
  createOAuthState,
  createSession,
  deleteSession,
  getRedirectUri,
  getSession,
  isAllowedRequestOrigin,
  isDiscordOAuthConfigured,
  renderOAuthCallbackHtml,
  timingSafeEqualsString,
} from './server/oauthHelpers.ts';

const DISCORD_AUTHORIZE_URL = 'https://discord.com/oauth2/authorize';
const DISCORD_TOKEN_URL = 'https://discord.com/api/v10/oauth2/token';
const DISCORD_API_BASE = 'https://discord.com/api/v10';
const DISCORD_SCOPE = 'identify guilds';
const DISCORD_PERM_ADMIN = 0x8n;
const DISCORD_PERM_MANAGE_GUILD = 0x20n;

// Allowlisted project files exposed read-only to authenticated owners in the Blueprint/Code tab
const ALLOWLISTED_SOURCE_FILES: Record<string, string> = {
  '.env.example': 'Environment variables template',
  'db/schema.sql': 'SQLite schema (with PostgreSQL migration notes)',
  'db/index.ts': 'Database connection, WAL setup & schema bootstrap',
  'db/repository.ts': 'Atomic transaction methods (purchase, transfer, voice, invites)',
  'bot/index.ts': 'Discord.js v14 bot entrypoint & required intents',
  'bot/deploy-commands.ts': 'Slash command registration script',
  'bot/commands/storePanel.ts': '/store-panel persistent panel command',
  'bot/commands/giveaway.ts': '/g giveaway slash command (products & custom prizes + conditions)',
  'bot/commands/panelBanner.ts': '/panel-banner set | remove | view slash command',
  'bot/commands/setBanner.ts': '/set-banner command (panel + optional bot profile banner)',
  'bot/commands/balance.ts': '/balance ephemeral command',
  'bot/events/ready.ts': 'Invite caching & startup voice scan',
  'bot/events/guildMemberAdd.ts': 'Invite join attribution handler',
  'bot/events/guildMemberRemove.ts': 'Leave tracking & optional clawback',
  'bot/events/voiceStateUpdate.ts': 'Voice join / leave / move tracker',
  'bot/events/interactionCreate.ts': 'Interaction router (menu, buttons, modals, autocomplete)',
  'bot/handlers/giveawayHandlers.ts': 'Giveaway condition evaluator, DM delivery, disqualification & reroll',
  'bot/handlers/productSelect.ts': 'Ephemeral product detail view',
  'bot/handlers/payWithInvites.ts': 'Atomic invite payment & DM delivery',
  'bot/handlers/transferInvites.ts': 'User Select + Modal atomic transfer flow',
  'bot/utils/bannerStorage.ts': 'Safe banner download, storage & live panel refresh',
  'bot/utils/formatters.ts': 'Discord embed, menu, button builders',
  'bot/utils/giveawayHelpers.ts': 'Giveaway duration parser & embed/button builders',
  'bot/utils/inviteCache.ts': 'Live invite cache (tracks 1-use & newly created links)',
  'bot/utils/registerCommands.ts': 'Instant per-guild slash command auto-registration',
  'server/oauthHelpers.ts': 'Discord OAuth2 CSRF & session helpers',
  'server.ts': 'Express API, OAuth2 callback & Vite server',
};

const safeHttpUrlSchema = z
  .string()
  .trim()
  .url('Must be a valid URL')
  .refine((value) => {
    try {
      const protocol = new URL(value).protocol;
      return protocol === 'https:' || protocol === 'http:';
    } catch {
      return false;
    }
  }, 'Only http:// and https:// URLs are allowed');

const productCreateSchema = z.object({
  name: z.string().trim().min(1, 'Product name is required').max(100),
  description: z.string().trim().max(500).optional().default(''),
  required_invites: z.coerce.number().int().min(1, 'Must require at least 1 invite').max(100000),
  product_url: safeHttpUrlSchema,
  tutorial_url: safeHttpUrlSchema,
  is_active: z.boolean().optional().default(true),
  sort_order: z.coerce.number().int().min(0).max(9999).optional().default(0),
});

const productUpdateSchema = productCreateSchema.partial();

const bannerUrlSchema = z
  .string()
  .trim()
  .refine((value) => {
    if (value === '') return true;
    if (/^\/api\/banners\/banner-[0-9a-zA-Z_-]+\.(png|jpg|jpeg|webp|gif)$/i.test(value)) {
      return true;
    }
    try {
      const protocol = new URL(value).protocol;
      return protocol === 'https:' || protocol === 'http:';
    } catch {
      return false;
    }
  }, 'Banner must be an http(s) image URL or an uploaded Discord banner')
  .transform((value) => (value === '' ? null : value));

const settingsPatchSchema = z.object({
  storefront_channel_id: z.string().trim().max(32).nullable().optional(),
  panel_title: z.string().trim().min(1).max(120).optional(),
  panel_description: z.string().trim().min(1).max(600).optional(),
  panel_banner_url: bannerUrlSchema.nullable().optional(),
  ignore_afk_channel: z.boolean().optional(),
  afk_channel_id: z.string().trim().max(32).nullable().optional(),
  clawback_on_leave: z.boolean().optional(),
  dm_recipient_on_transfer: z.boolean().optional(),
});

const adjustInvitesSchema = z.object({
  delta: z.coerce.number().int().min(-10000).max(10000).refine((v) => v !== 0, 'Adjustment cannot be zero'),
  note: z.string().trim().max(160).optional(),
});

const giveawayCreateSchema = z.object({
  channel_id: z.string().trim().min(10, 'Enter a valid Discord channel ID').max(32),
  duration: z.string().trim().min(1, 'Duration is required').max(40),
  product_id: z.coerce.number().int().positive().nullable().optional(),
  prize_name: z.string().trim().max(120).optional().default(''),
  prize_url: z.string().trim().max(500).optional().default(''),
  tutorial_url: z.string().trim().max(500).optional().default(''),
  prize_note: z.string().trim().max(500).optional().default(''),
  winner_count: z.coerce.number().int().min(1).max(20).optional().default(1),
  voice_match_giveaway: z.boolean().optional().default(false),
  min_voice_minutes: z.coerce.number().int().min(0).max(43200).optional().default(0),
  required_invites: z.coerce.number().int().min(0).max(10000).optional().default(0),
  required_role_id: z.string().trim().max(32).optional().default(''),
});

const localClaimSchema = z.object({
  username: z.string().trim().min(2).max(40).optional().default('owner'),
  password: z.string().min(8, 'Use at least 8 characters').max(128),
});

const localLoginSchema = z.object({
  password: z.string().min(1).max(128),
});

const app = express();
// Required behind AI Studio's Nginx reverse proxy so Secure cookies are emitted cleanly
app.set('trust proxy', 1);
app.use(express.json({ limit: '1mb' }));
app.use(cookieParser());

const BASE_COOKIE_OPTIONS = {
  httpOnly: true,
  secure: true,
  sameSite: 'none' as const,
  path: '/',
};

const STATE_COOKIE_OPTIONS = {
  httpOnly: true,
  secure: true,
  sameSite: 'none' as const,
  path: '/auth/callback',
};

function requireAllowedOrigin(req: Request, res: Response, next: NextFunction): void {
  if (!isAllowedRequestOrigin(req.headers.origin)) {
    res.status(403).json({ error: 'Forbidden origin' });
    return;
  }
  next();
}

function requireOwnerAuth(req: Request, res: Response, next: NextFunction): void {
  const sid = req.cookies?.[SESSION_COOKIE_NAME] as string | undefined;
  const session = getSession(sid);
  if (!session) {
    res.status(401).json({ error: 'Owner authentication required.' });
    return;
  }
  next();
}

// ---------------------------------------------------------------------------
// Auth & OAuth2 Routes
// ---------------------------------------------------------------------------

app.get('/api/auth/status', (req, res) => {
  const sid = req.cookies?.[SESSION_COOKIE_NAME] as string | undefined;
  const session = getSession(sid);
  const envPasscodeSet = Boolean(process.env['DASHBOARD_ADMIN_PASSCODE']?.trim());
  const localClaimed = hasLocalOwnerCredential();
  const discordConfigured = isDiscordOAuthConfigured();

  res.json({
    authenticated: Boolean(session),
    user: session?.user ?? null,
    discord_oauth_configured: discordConfigured,
    discord_bot_token_configured: Boolean(process.env['DISCORD_BOT_TOKEN']?.trim()),
    bot_connected: Boolean(getActiveBotClient()?.isReady()),
    env_passcode_configured: envPasscodeSet,
    local_owner_claimed: localClaimed,
    needs_first_run_claim: !discordConfigured && !envPasscodeSet && !localClaimed,
    guild_id: DEFAULT_GUILD_ID,
    database_path: getDatabasePath(),
    redirect_uri: getRedirectUri('/auth/callback'),
  });
});

app.get('/api/auth/url', (_req, res) => {
  const clientId = process.env['DISCORD_CLIENT_ID']?.trim();
  if (!clientId || !process.env['DISCORD_CLIENT_SECRET']?.trim()) {
    res.status(400).json({
      error: 'DISCORD_CLIENT_ID and DISCORD_CLIENT_SECRET are not configured in Settings > Secrets.',
    });
    return;
  }

  const { state, nonce } = createOAuthState();
  res.cookie(STATE_COOKIE_NAME, nonce, {
    ...STATE_COOKIE_OPTIONS,
    maxAge: 10 * 60 * 1000,
  });

  const params = new URLSearchParams({
    client_id: clientId,
    redirect_uri: getRedirectUri('/auth/callback'),
    response_type: 'code',
    scope: DISCORD_SCOPE,
    state,
    prompt: 'consent',
  });

  res.json({ url: `${DISCORD_AUTHORIZE_URL}?${params.toString()}` });
});

app.get(['/auth/callback', '/auth/callback/'], async (req, res) => {
  const error = typeof req.query['error'] === 'string' ? req.query['error'] : undefined;
  const code = typeof req.query['code'] === 'string' ? req.query['code'] : undefined;
  const state = typeof req.query['state'] === 'string' ? req.query['state'] : undefined;
  const stateNonce = req.cookies?.[STATE_COOKIE_NAME] as string | undefined;

  res.clearCookie(STATE_COOKIE_NAME, STATE_COOKIE_OPTIONS);

  if (error || !code || !consumeOAuthState(state, stateNonce)) {
    res
      .status(400)
      .type('html')
      .send(renderOAuthCallbackHtml(false, error || 'Invalid or expired OAuth state'));
    return;
  }

  try {
    const tokenResp = await fetch(DISCORD_TOKEN_URL, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Accept: 'application/json',
      },
      body: new URLSearchParams({
        client_id: process.env['DISCORD_CLIENT_ID'] || '',
        client_secret: process.env['DISCORD_CLIENT_SECRET'] || '',
        grant_type: 'authorization_code',
        code,
        redirect_uri: getRedirectUri('/auth/callback'),
      }),
    });

    const tokenData = (await tokenResp.json()) as { access_token?: string; error_description?: string; error?: string };
    if (!tokenResp.ok || !tokenData.access_token) {
      throw new Error(tokenData.error_description || tokenData.error || 'Discord token exchange failed');
    }

    const userResp = await fetch(`${DISCORD_API_BASE}/users/@me`, {
      headers: { Authorization: `Bearer ${tokenData.access_token}` },
    });
    if (!userResp.ok) {
      throw new Error('Failed to fetch Discord user profile');
    }
    const discordUser = (await userResp.json()) as {
      id: string;
      username: string;
      global_name?: string | null;
      avatar?: string | null;
    };

    // Enforce Owner / Guild Admin authorization
    const ownerAllowlist = (process.env['OWNER_USER_IDS'] || '')
      .split(',')
      .map((id) => id.trim())
      .filter(Boolean);
    const configuredGuildId = process.env['DISCORD_GUILD_ID']?.trim();

    let authorized = ownerAllowlist.includes(discordUser.id);
    let roleLabel = 'Server Owner';

    if (!authorized && configuredGuildId) {
      const guildsResp = await fetch(`${DISCORD_API_BASE}/users/@me/guilds`, {
        headers: { Authorization: `Bearer ${tokenData.access_token}` },
      });
      if (guildsResp.ok) {
        const guilds = (await guildsResp.json()) as Array<{
          id: string;
          owner?: boolean;
          permissions?: string;
        }>;
        const target = guilds.find((g) => g.id === configuredGuildId);
        if (target) {
          const perms = BigInt(target.permissions || '0');
          if (target.owner) {
            authorized = true;
            roleLabel = 'Guild Owner';
          } else if (
            (perms & DISCORD_PERM_ADMIN) === DISCORD_PERM_ADMIN ||
            (perms & DISCORD_PERM_MANAGE_GUILD) === DISCORD_PERM_MANAGE_GUILD
          ) {
            authorized = true;
            roleLabel = 'Guild Admin';
          }
        }
      }
    }

    // If neither OWNER_USER_IDS nor DISCORD_GUILD_ID is configured yet, deny by default unless explicitly set
    if (!authorized) {
      res
        .status(403)
        .type('html')
        .send(
          renderOAuthCallbackHtml(
            false,
            `Discord user ${discordUser.username} (${discordUser.id}) is not in OWNER_USER_IDS or does not hold Manage Server / Administrator permission.`,
          ),
        );
      return;
    }

    const avatarUrl = discordUser.avatar
      ? `https://cdn.discordapp.com/avatars/${discordUser.id}/${discordUser.avatar}.png?size=128`
      : null;

    const sessionId = createSession(
      {
        id: discordUser.id,
        username: discordUser.username,
        displayName: discordUser.global_name || discordUser.username,
        avatarUrl,
        authProvider: 'discord',
        roleLabel,
      },
      tokenData.access_token,
    );

    res.cookie(SESSION_COOKIE_NAME, sessionId, {
      ...BASE_COOKIE_OPTIONS,
      maxAge: 7 * 24 * 60 * 60 * 1000,
    });
    res.type('html').send(renderOAuthCallbackHtml(true));
  } catch (err) {
    console.error('[GuildStore] Discord OAuth callback error:', err);
    res
      .status(500)
      .type('html')
      .send(renderOAuthCallbackHtml(false, 'Discord token exchange failed. Check client credentials.'));
  }
});

// First-run inline owner claim (only active when Discord OAuth2 and DASHBOARD_ADMIN_PASSCODE are unset)
app.post('/api/auth/local-claim', requireAllowedOrigin, (req, res) => {
  if (isDiscordOAuthConfigured() || process.env['DASHBOARD_ADMIN_PASSCODE']?.trim()) {
    res.status(403).json({ error: 'Local first-run claim is disabled because external authentication is configured.' });
    return;
  }
  if (hasLocalOwnerCredential()) {
    res.status(409).json({ error: 'Owner passcode has already been claimed. Please sign in.' });
    return;
  }

  const parsed = localClaimSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid credentials' });
    return;
  }

  const claimed = claimLocalOwnerCredential(parsed.data.username, parsed.data.password);
  if (!claimed) {
    res.status(409).json({ error: 'Owner passcode has already been claimed.' });
    return;
  }

  const sessionId = createSession({
    id: 'local-owner',
    username: parsed.data.username,
    displayName: parsed.data.username,
    avatarUrl: null,
    authProvider: 'local',
    roleLabel: 'Local Owner',
  });

  res.cookie(SESSION_COOKIE_NAME, sessionId, {
    ...BASE_COOKIE_OPTIONS,
    maxAge: 7 * 24 * 60 * 60 * 1000,
  });
  res.json({ ok: true });
});

app.post('/api/auth/local-login', requireAllowedOrigin, (req, res) => {
  const parsed = localLoginSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Passcode is required.' });
    return;
  }

  const envPasscode = process.env['DASHBOARD_ADMIN_PASSCODE']?.trim();
  if (envPasscode) {
    if (!timingSafeEqualsString(parsed.data.password, envPasscode)) {
      res.status(401).json({ error: 'Incorrect passcode.' });
      return;
    }
    const sessionId = createSession({
      id: 'local-owner',
      username: 'owner',
      displayName: 'Server Owner',
      avatarUrl: null,
      authProvider: 'local',
      roleLabel: 'Local Owner',
    });
    res.cookie(SESSION_COOKIE_NAME, sessionId, {
      ...BASE_COOKIE_OPTIONS,
      maxAge: 7 * 24 * 60 * 60 * 1000,
    });
    res.json({ ok: true });
    return;
  }

  const verified = verifyLocalOwnerCredential(parsed.data.password);
  if (!verified.ok) {
    res.status(401).json({ error: 'Incorrect passcode.' });
    return;
  }

  const sessionId = createSession({
    id: 'local-owner',
    username: verified.username || 'owner',
    displayName: verified.username || 'Server Owner',
    avatarUrl: null,
    authProvider: 'local',
    roleLabel: 'Local Owner',
  });
  res.cookie(SESSION_COOKIE_NAME, sessionId, {
    ...BASE_COOKIE_OPTIONS,
    maxAge: 7 * 24 * 60 * 60 * 1000,
  });
  res.json({ ok: true });
});

app.post('/api/auth/logout', requireAllowedOrigin, (req, res) => {
  const sid = req.cookies?.[SESSION_COOKIE_NAME] as string | undefined;
  deleteSession(sid);
  res.clearCookie(SESSION_COOKIE_NAME, BASE_COOKIE_OPTIONS);
  res.json({ ok: true });
});

// ---------------------------------------------------------------------------
// Protected Owner Dashboard API Routes
// ---------------------------------------------------------------------------

app.get('/api/overview', requireOwnerAuth, (_req, res) => {
  res.json({
    summary: getDashboardSummary(DEFAULT_GUILD_ID),
    settings: getGuildSettings(DEFAULT_GUILD_ID),
    recent_orders: listOrders(DEFAULT_GUILD_ID, 6),
    recent_transfers: listTransfers(DEFAULT_GUILD_ID, 6),
    active_voice: listActiveVoiceSessions(DEFAULT_GUILD_ID),
  });
});

// Products CRUD
app.get('/api/products', requireOwnerAuth, (_req, res) => {
  res.json({ products: listProducts(DEFAULT_GUILD_ID) });
});

app.post('/api/products', requireAllowedOrigin, requireOwnerAuth, async (req, res) => {
  const parsed = productCreateSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid product payload' });
    return;
  }
  const product = createProduct(DEFAULT_GUILD_ID, parsed.data);
  const panel_updated = await refreshStorefrontPanelViaBot(DEFAULT_GUILD_ID);
  res.status(201).json({ product, panel_updated });
});

app.put('/api/products/:id', requireAllowedOrigin, requireOwnerAuth, async (req, res) => {
  const id = Number.parseInt(req.params['id'] || '', 10);
  if (!Number.isFinite(id) || id <= 0) {
    res.status(400).json({ error: 'Invalid product ID' });
    return;
  }
  const parsed = productUpdateSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid product update' });
    return;
  }
  const updated = updateProduct(DEFAULT_GUILD_ID, id, parsed.data);
  if (!updated) {
    res.status(404).json({ error: 'Product not found' });
    return;
  }
  const panel_updated = await refreshStorefrontPanelViaBot(DEFAULT_GUILD_ID);
  res.json({ product: updated, panel_updated });
});

app.delete('/api/products/:id', requireAllowedOrigin, requireOwnerAuth, async (req, res) => {
  const id = Number.parseInt(req.params['id'] || '', 10);
  if (!Number.isFinite(id) || id <= 0) {
    res.status(400).json({ error: 'Invalid product ID' });
    return;
  }
  const deleted = deleteProduct(DEFAULT_GUILD_ID, id);
  if (!deleted) {
    res.status(404).json({ error: 'Product not found' });
    return;
  }
  const panel_updated = await refreshStorefrontPanelViaBot(DEFAULT_GUILD_ID);
  res.json({ ok: true, panel_updated });
});

// Members & Invite Adjustments
app.get('/api/members', requireOwnerAuth, (_req, res) => {
  res.json({
    members: listMembers(DEFAULT_GUILD_ID),
    active_voice: listActiveVoiceSessions(DEFAULT_GUILD_ID),
  });
});

app.post('/api/members/:userId/adjust-invites', requireAllowedOrigin, requireOwnerAuth, (req, res) => {
  const userId = req.params['userId'] || '';
  const parsed = adjustInvitesSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid adjustment' });
    return;
  }
  try {
    const member = adjustMemberInvitesAtomic(
      DEFAULT_GUILD_ID,
      userId,
      parsed.data.delta,
      parsed.data.note,
    );
    res.json({ member });
  } catch (err) {
    res.status(400).json({ error: err instanceof Error ? err.message : 'Failed to adjust invites' });
  }
});

// Audit Logs
app.get('/api/logs', requireOwnerAuth, (_req, res) => {
  res.json({
    orders: listOrders(DEFAULT_GUILD_ID, 250),
    transfers: listTransfers(DEFAULT_GUILD_ID, 250),
    invite_events: listInviteEvents(DEFAULT_GUILD_ID, 250),
  });
});

// Live tracked invite links & verified join attributions
app.get('/api/invites', requireOwnerAuth, (_req, res) => {
  res.json({
    invites: listGuildInvites(DEFAULT_GUILD_ID),
    attributions: listInviteAttributions(DEFAULT_GUILD_ID),
    bot_connected: Boolean(getActiveBotClient()?.isReady()),
  });
});

// Giveaways (real Discord posting, condition enforcement & private DM delivery)
app.get('/api/giveaways', requireOwnerAuth, (_req, res) => {
  res.json({
    giveaways: listGiveaways(DEFAULT_GUILD_ID),
    products: listProducts(DEFAULT_GUILD_ID),
    bot_connected: Boolean(getActiveBotClient()?.isReady()),
  });
});

app.post('/api/giveaways', requireAllowedOrigin, requireOwnerAuth, async (req, res) => {
  const parsed = giveawayCreateSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid giveaway payload' });
    return;
  }

  const durationSeconds = parseDurationToSeconds(parsed.data.duration);
  if (!durationSeconds) {
    res.status(400).json({
      error: 'Invalid duration. Use examples like 30s, 10m, 1h, 2d (10s to 30d).',
    });
    return;
  }

  let productId: number | null = null;
  let prizeName = parsed.data.prize_name.trim();
  let prizeUrl = parsed.data.prize_url.trim() || null;
  let tutorialUrl = parsed.data.tutorial_url.trim() || null;

  if (parsed.data.product_id) {
    const product = getProductById(DEFAULT_GUILD_ID, parsed.data.product_id);
    if (!product) {
      res.status(404).json({ error: 'Selected product was not found.' });
      return;
    }
    productId = product.id;
    prizeName = prizeName || product.name;
    prizeUrl = prizeUrl || product.product_url;
    tutorialUrl = tutorialUrl || product.tutorial_url;
  }

  if (!prizeName) {
    res.status(400).json({ error: 'Pick a store product or enter a custom prize name.' });
    return;
  }

  if (tutorialUrl) {
    try {
      const proto = new URL(tutorialUrl).protocol;
      if (proto !== 'https:' && proto !== 'http:') throw new Error('bad protocol');
    } catch {
      res.status(400).json({ error: 'Tutorial URL must start with https:// or http://' });
      return;
    }
  }

  const giveaway = createGiveaway({
    guildId: DEFAULT_GUILD_ID,
    channelId: parsed.data.channel_id,
    createdById: 'dashboard-owner',
    productId,
    prizeName,
    prizeUrl,
    tutorialUrl,
    prizeNote: parsed.data.prize_note.trim() || null,
    winnerCount: parsed.data.winner_count,
    durationSeconds,
    voiceMatchGiveaway: parsed.data.voice_match_giveaway,
    requiredVoiceSeconds: parsed.data.voice_match_giveaway
      ? durationSeconds
      : parsed.data.min_voice_minutes * 60,
    requiredInvites: parsed.data.required_invites,
    requiredRoleId: parsed.data.required_role_id.trim() || null,
  });

  const posted = await postGiveawayViaBot(giveaway);
  res.status(201).json({ giveaway, posted });
});

app.post('/api/giveaways/:id/end', requireAllowedOrigin, requireOwnerAuth, async (req, res) => {
  const id = Number.parseInt(req.params['id'] || '', 10);
  if (!Number.isFinite(id) || id <= 0) {
    res.status(400).json({ error: 'Invalid giveaway ID' });
    return;
  }
  const result = await endGiveawayViaBot(id);
  if (!result.ok) {
    res.status(400).json({ error: result.message });
    return;
  }
  res.json(result);
});

app.post('/api/giveaways/:id/reroll', requireAllowedOrigin, requireOwnerAuth, async (req, res) => {
  const id = Number.parseInt(req.params['id'] || '', 10);
  if (!Number.isFinite(id) || id <= 0) {
    res.status(400).json({ error: 'Invalid giveaway ID' });
    return;
  }
  const result = await rerollGiveawayViaBot(id);
  if (!result.ok) {
    res.status(400).json({ error: result.message });
    return;
  }
  res.json(result);
});

// Settings
app.get('/api/settings', requireOwnerAuth, (_req, res) => {
  res.json({ settings: getGuildSettings(DEFAULT_GUILD_ID) });
});

app.put('/api/settings', requireAllowedOrigin, requireOwnerAuth, async (req, res) => {
  const parsed = settingsPatchSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid settings' });
    return;
  }
  const settings = updateGuildSettings(DEFAULT_GUILD_ID, parsed.data);
  const panel_updated = await refreshStorefrontPanelViaBot(DEFAULT_GUILD_ID);
  res.json({ settings, panel_updated });
});

// Serve banners uploaded via Discord `/set-banner` safely (no path traversal)
app.get('/api/banners/:filename', (req, res) => {
  const filename = path.basename(req.params['filename'] || '');
  if (!/^banner-[0-9a-zA-Z_-]+\.(png|jpg|jpeg|webp|gif)$/i.test(filename)) {
    res.status(400).json({ error: 'Invalid banner filename' });
    return;
  }
  const bannersDir = getBannersDir();
  const resolved = path.resolve(bannersDir, filename);
  if (!resolved.startsWith(bannersDir + path.sep) || !fs.existsSync(resolved)) {
    res.status(404).json({ error: 'Banner not found' });
    return;
  }
  res.setHeader('Cache-Control', 'public, max-age=86400');
  res.sendFile(resolved);
});

// Trigger instant Discord slash command registration from the Owner Dashboard
app.post('/api/bot/sync-commands', requireAllowedOrigin, requireOwnerAuth, async (_req, res) => {
  try {
    const result = await syncSlashCommandsViaRest();
    res.json(result);
  } catch (err) {
    res.status(400).json({ error: err instanceof Error ? err.message : 'Failed to sync Discord commands.' });
  }
});

// Read-only Allowlisted Blueprint / Code Explorer for Owners
app.get('/api/source-files', requireOwnerAuth, (_req, res) => {
  const files = Object.entries(ALLOWLISTED_SOURCE_FILES).map(([filePath, description]) => ({
    path: filePath,
    description,
  }));
  res.json({ files });
});

app.get('/api/source-files/content', requireOwnerAuth, (req, res) => {
  const requested = typeof req.query['path'] === 'string' ? req.query['path'] : '';
  if (!Object.prototype.hasOwnProperty.call(ALLOWLISTED_SOURCE_FILES, requested)) {
    res.status(403).json({ error: 'File is not allowlisted for viewing.' });
    return;
  }

  const rootDir = path.resolve(process.cwd());
  const resolved = path.resolve(rootDir, requested);
  if (!resolved.startsWith(rootDir + path.sep) || !fs.existsSync(resolved)) {
    res.status(404).json({ error: 'File not found.' });
    return;
  }

  const content = fs.readFileSync(resolved, 'utf8');
  res.json({
    path: requested,
    description: ALLOWLISTED_SOURCE_FILES[requested],
    content,
  });
});

// Initialize SQLite immediately on server boot
getDb();

// Start Vite dev middleware or serve static production build on 0.0.0.0:3000
async function startServer() {
  const port = Number(process.env['PORT'] || 3000);

  if (process.env['NODE_ENV'] !== 'production') {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.resolve('dist');
    app.use(express.static(distPath));
    app.get(/.*/, (_req, res) => {
      res.sendFile(path.join(distPath, 'index.html'));
    });
  }

  app.listen(port, '0.0.0.0', () => {
    console.log(`[GuildStore Server] Listening on http://0.0.0.0:${port}`);
    // Optionally boot the live Discord.js v14 bot if DISCORD_BOT_TOKEN is configured
    startDiscordBot();
  });
}

startServer().catch((err) => {
  console.error('[GuildStore Server] Fatal startup error:', err);
  process.exit(1);
});
