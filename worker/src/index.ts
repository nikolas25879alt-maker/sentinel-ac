// worker/src/index.ts
// SentinelAC Cloudflare Workers API v2
// - Pure REST API (frontend hosted on GitHub Pages)
// - Discord OAuth2 login + Master ADMIN_TOKEN fallback
// - Role-based Admin Panel (users, roles, bulk rules, scan deletion, audit logs)
// - 6-digit PIN sessions, live incremental scan streaming, SHA-256 findings for VirusTotal

import {
  generateNumericPin,
  generateSessionId,
  generateToken,
  sha256Hex,
  timingSafeEqualStrings,
} from './crypto';
import type {
  AuthActor,
  CompleteScanRequest,
  CreateSessionRequest,
  CustomRuleInput,
  Env,
  FindingSection,
  FindingSeverity,
  IncomingFinding,
  ProgressUpdateRequest,
  UserRole,
  VerifyPinRequest,
} from './types';

const VALID_SECTIONS = new Set<FindingSection>([
  'cheats',
  'indications',
  'suspicious',
  'defender',
  'devices',
  'system',
  'accounts',
]);

const VALID_GAMES = new Set([
  'FiveM',
  'Minecraft',
  'Counter-Strike 2',
  'Fortnite',
  'Rust',
  'Rainbow Six Siege',
  'Roblox',
  'Call of Duty',
  'DayZ',
  'Free Fire',
]);

function corsHeaders(env: Env, request: Request): Record<string, string> {
  const configured = env.ALLOWED_ORIGIN?.trim() || '*';
  const reqOrigin = request.headers.get('Origin') || '*';
  const allowOrigin =
    configured === '*'
      ? '*'
      : configured
          .split(',')
          .map((s) => s.trim())
          .includes(reqOrigin)
      ? reqOrigin
      : configured.split(',')[0].trim();

  return {
    'Access-Control-Allow-Origin': allowOrigin,
    'Access-Control-Allow-Methods': 'GET, POST, PATCH, DELETE, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type, Authorization, X-Upload-Token',
    'Access-Control-Max-Age': '86400',
  };
}

function jsonResponse(data: unknown, status: number, env: Env, request: Request): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
      ...corsHeaders(env, request),
    },
  });
}

async function readJsonBody<T>(request: Request, maxBytes = 4 * 1024 * 1024): Promise<T | null> {
  const contentLength = request.headers.get('Content-Length');
  if (contentLength && Number(contentLength) > maxBytes) {
    return null;
  }
  try {
    return (await request.json()) as T;
  } catch {
    return null;
  }
}

async function resolveActor(request: Request, env: Env): Promise<AuthActor | null> {
  const authHeader = request.headers.get('Authorization') || '';
  if (!authHeader.startsWith('Bearer ')) return null;
  const provided = authHeader.slice(7).trim();
  if (!provided) return null;

  // 1. Check Master ADMIN_TOKEN first
  if (env.ADMIN_TOKEN && (await timingSafeEqualStrings(provided, env.ADMIN_TOKEN))) {
    return {
      kind: 'master_token',
      userId: 'master-admin',
      username: 'Master Admin',
      globalName: 'Master Admin',
      role: 'admin',
    };
  }

  // 2. Check Discord OAuth session token in D1
  const tokenHash = await sha256Hex(provided);
  const row = await env.DB.prepare(
    `SELECT u.id, u.discord_id, u.username, u.global_name, u.avatar_url, u.role, u.banned, s.expires_at
     FROM auth_sessions s
     JOIN users u ON u.id = s.user_id
     WHERE s.token_hash = ?`
  )
    .bind(tokenHash)
    .first<{
      id: string;
      discord_id: string;
      username: string;
      global_name: string;
      avatar_url: string;
      role: UserRole;
      banned: number;
      expires_at: string;
    }>();

  if (!row || row.banned === 1) return null;
  if (new Date(row.expires_at).getTime() < Date.now()) {
    await env.DB.prepare(`DELETE FROM auth_sessions WHERE token_hash = ?`).bind(tokenHash).run();
    return null;
  }

  return {
    kind: 'discord',
    userId: row.id,
    discordId: row.discord_id,
    username: row.username,
    globalName: row.global_name || row.username,
    avatarUrl: row.avatar_url,
    role: row.role,
  };
}

function canStaff(actor: AuthActor | null): actor is AuthActor {
  return !!actor && (actor.role === 'admin' || actor.role === 'staff');
}

function canAdmin(actor: AuthActor | null): actor is AuthActor {
  return !!actor && actor.role === 'admin';
}

async function writeAudit(env: Env, actor: string, action: string, target = '', detail = ''): Promise<void> {
  try {
    await env.DB.prepare(
      `INSERT INTO audit_logs (id, actor, action, target, detail, created_at)
       VALUES (?, ?, ?, ?, ?, ?)`
    )
      .bind(generateToken(8), actor.slice(0, 64), action.slice(0, 64), target.slice(0, 128), detail.slice(0, 400), new Date().toISOString())
      .run();
  } catch {
    // Non-fatal
  }
}

async function requireUploadToken(
  request: Request,
  env: Env,
  sessionId: string
): Promise<{ ok: boolean; session?: Record<string, unknown> }> {
  const token =
    request.headers.get('X-Upload-Token')?.trim() ||
    (request.headers.get('Authorization')?.startsWith('Bearer ')
      ? request.headers.get('Authorization')!.slice(7).trim()
      : '');

  if (!token) return { ok: false };

  const session = await env.DB.prepare(`SELECT * FROM sessions WHERE id = ?`)
    .bind(sessionId)
    .first<Record<string, unknown>>();

  if (!session || typeof session.upload_token_hash !== 'string') return { ok: false };

  const providedHash = await sha256Hex(token);
  const valid = await timingSafeEqualStrings(providedHash, session.upload_token_hash);
  return valid ? { ok: true, session } : { ok: false };
}

function normalizeSeverity(raw: IncomingFinding['severity']): FindingSeverity {
  if (raw === 'detection' || raw === 'warning' || raw === 'info') return raw;
  if (typeof raw === 'number') {
    if (raw >= 3) return 'detection';
    if (raw >= 1) return 'warning';
    return 'info';
  }
  const lower = String(raw || '').toLowerCase();
  if (lower === 'high' || lower === 'critical' || lower === 'detection') return 'detection';
  if (lower === 'medium' || lower === 'low' || lower === 'warning' || lower === 'warn') return 'warning';
  return 'info';
}

function normalizeSection(rawSection?: string, rawCategory?: string, title?: string): FindingSection {
  const candidate = (rawSection || '').toLowerCase() as FindingSection;
  if (VALID_SECTIONS.has(candidate)) return candidate;
  const text = `${rawCategory || ''} ${title || ''}`.toLowerCase();
  if (
    text.includes('cheat') ||
    text.includes('injector') ||
    text.includes('loader') ||
    text.includes('client') ||
    text.includes('clicker') ||
    text.includes('manual map') ||
    text.includes('dll proxy') ||
    text.includes('dll hijack') ||
    text.includes('executor') ||
    text.includes('rpf')
  ) {
    return 'cheats';
  }
  if (text.includes('defender') || text.includes('quarantine') || text.includes('mpthreat')) return 'defender';
  if (text.includes('usb') || text.includes('device') || text.includes('drive') || text.includes('disconnected')) return 'devices';
  if (text.includes('account') || text.includes('steam') || text.includes('discord') || text.includes('alt') || text.includes('epic') || text.includes('r6')) return 'accounts';
  if (
    text.includes('suspicious') ||
    text.includes('unsigned') ||
    text.includes('packed') ||
    text.includes('obfuscat') ||
    text.includes('disguised pe') ||
    text.includes('vulnerable driver') ||
    text.includes('yara')
  ) {
    return 'suspicious';
  }
  if (text.includes('system') || text.includes('windows') || text.includes('serial') || text.includes('logon') || text.includes('boot') || text.includes('vpn')) return 'system';
  return 'indications';
}

function slugifyDoc(title: string): string {
  const lower = title.toLowerCase();
  if (lower.includes('dma')) return 'dma-found';
  if (lower.includes('kmbox') || lower.includes('arduino')) return 'kmbox-usb';
  if (lower.includes('mapped driver') || lower.includes('manual')) return 'mapped-driver';
  if (lower.includes('symbol cache') || lower.includes('pdb')) return 'kernel-mapper';
  if (lower.includes('vulnerable driver') || lower.includes('byovd')) return 'vulnerable-driver';
  if (lower.includes('dll') && (lower.includes('hijack') || lower.includes('proxy'))) return 'dll-hijack';
  if (lower.includes('dps')) return 'dps-erased';
  if (lower.includes('srum')) return 'srum-tamper';
  if (lower.includes('usn')) return 'usn-journal-cleared';
  if (lower.includes('bam')) return 'bam-cleaned';
  if (lower.includes('install date')) return 'spoofed-install-date';
  if (lower.includes('powershell') || lower.includes('.bat') || lower.includes('.cmd')) return 'script-execution';
  if (lower.includes('secure boot') || lower.includes('core isolation') || lower.includes('hvci')) return 'core-isolation';
  if (lower.includes('usb') || lower.includes('device')) return 'device-removed';
  if (lower.includes('browser')) return 'browser-checks';
  if (lower.includes('steam') || lower.includes('discord') || lower.includes('account')) return 'alt-accounts';
  if (lower.includes('disguised pe') || lower.includes('packed') || lower.includes('obfuscat') || lower.includes('clicker')) return 'yara-pe';
  return lower.replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 64);
}

function formatUtcTimestamp(date = new Date()): string {
  return date.toISOString().replace('T', ' ').slice(0, 19);
}

function sanitizeSha256(raw?: string): string {
  if (!raw) return '';
  const cleaned = raw.trim().toLowerCase();
  return /^[a-f0-9]{64}$/.test(cleaned) ? cleaned : '';
}

function getFrontendBase(env: Env, fallback?: string): string {
  const raw = (fallback || env.FRONTEND_URL || 'https://nikolas25879alt-maker.github.io/sentinel-ac').trim();
  return raw.replace(/\/+$/, '');
}

export default {
  async fetch(request: Request, env: Env, _ctx: ExecutionContext): Promise<Response> {
    if (request.method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: corsHeaders(env, request) });
    }

    const url = new URL(request.url);
    const path = url.pathname.replace(/\/+$/, '') || '/';
    const method = request.method.toUpperCase();

    try {
      // ── Health & Auth Capabilities ──────────────────────────────────────────
      if (path === '/api/health' && method === 'GET') {
        return jsonResponse(
          {
            ok: true,
            service: 'sentinel-ac-api',
            version: '3.8.0',
            discordOAuthEnabled: !!(env.DISCORD_CLIENT_ID && env.DISCORD_CLIENT_SECRET),
            timestamp: new Date().toISOString(),
          },
          200,
          env,
          request
        );
      }

      // ── Discord OAuth2 Login Redirect ───────────────────────────────────────
      if (path === '/api/auth/discord/login' && method === 'GET') {
        if (!env.DISCORD_CLIENT_ID || !env.DISCORD_CLIENT_SECRET) {
          return jsonResponse(
            {
              error:
                'Discord OAuth2 is not configured yet. Set DISCORD_CLIENT_ID and DISCORD_CLIENT_SECRET via Wrangler secrets.',
            },
            501,
            env,
            request
          );
        }

        const returnTo = url.searchParams.get('returnTo') || getFrontendBase(env) + '/dashboard.html';
        const redirectUri = `${url.origin}/api/auth/discord/callback`;
        const statePayload = btoa(JSON.stringify({ returnTo, nonce: generateToken(8) }));

        const discordUrl = new URL('https://discord.com/api/oauth2/authorize');
        discordUrl.searchParams.set('client_id', env.DISCORD_CLIENT_ID);
        discordUrl.searchParams.set('redirect_uri', redirectUri);
        discordUrl.searchParams.set('response_type', 'code');
        discordUrl.searchParams.set('scope', 'identify');
        discordUrl.searchParams.set('state', statePayload);

        return Response.redirect(discordUrl.toString(), 302);
      }

      // ── Discord OAuth2 Callback ─────────────────────────────────────────────
      if (path === '/api/auth/discord/callback' && method === 'GET') {
        if (!env.DISCORD_CLIENT_ID || !env.DISCORD_CLIENT_SECRET) {
          return new Response('Discord OAuth2 secrets not configured.', { status: 501 });
        }

        const code = url.searchParams.get('code');
        const stateRaw = url.searchParams.get('state') || '';
        let returnTo = getFrontendBase(env) + '/dashboard.html';
        try {
          const parsed = JSON.parse(atob(stateRaw)) as { returnTo?: string };
          if (parsed.returnTo && (parsed.returnTo.startsWith('https://') || parsed.returnTo.startsWith('http://localhost'))) {
            returnTo = parsed.returnTo;
          }
        } catch {
          // Use default returnTo
        }

        if (!code) {
          return Response.redirect(`${returnTo}#auth_error=missing_code`, 302);
        }

        const redirectUri = `${url.origin}/api/auth/discord/callback`;
        const tokenResp = await fetch('https://discord.com/api/oauth2/token', {
          method: 'POST',
          headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
          body: new URLSearchParams({
            client_id: env.DISCORD_CLIENT_ID,
            client_secret: env.DISCORD_CLIENT_SECRET,
            grant_type: 'authorization_code',
            code,
            redirect_uri: redirectUri,
          }),
        });

        if (!tokenResp.ok) {
          return Response.redirect(`${returnTo}#auth_error=token_exchange_failed`, 302);
        }

        const tokenJson = (await tokenResp.json()) as { access_token?: string };
        if (!tokenJson.access_token) {
          return Response.redirect(`${returnTo}#auth_error=no_access_token`, 302);
        }

        const userResp = await fetch('https://discord.com/api/users/@me', {
          headers: { Authorization: `Bearer ${tokenJson.access_token}` },
        });
        if (!userResp.ok) {
          return Response.redirect(`${returnTo}#auth_error=user_fetch_failed`, 302);
        }

        const dUser = (await userResp.json()) as {
          id: string;
          username: string;
          global_name?: string;
          avatar?: string;
        };

        const avatarUrl = dUser.avatar
          ? `https://cdn.discordapp.com/avatars/${dUser.id}/${dUser.avatar}.png?size=128`
          : `https://cdn.discordapp.com/embed/avatars/0.png`;

        const nowIso = new Date().toISOString();
        const existing = await env.DB.prepare(`SELECT id, role, banned FROM users WHERE discord_id = ?`)
          .bind(dUser.id)
          .first<{ id: string; role: UserRole; banned: number }>();

        const adminIds = new Set(
          (env.ADMIN_DISCORD_IDS || '')
            .split(',')
            .map((s) => s.trim())
            .filter(Boolean)
        );

        let userId: string;
        if (existing) {
          if (existing.banned === 1) {
            return Response.redirect(`${returnTo}#auth_error=account_banned`, 302);
          }
          userId = existing.id;
          const nextRole: UserRole = adminIds.has(dUser.id) ? 'admin' : existing.role;
          await env.DB.prepare(
            `UPDATE users SET username = ?, global_name = ?, avatar_url = ?, role = ?, last_login_at = ? WHERE id = ?`
          )
            .bind(dUser.username, dUser.global_name || dUser.username, avatarUrl, nextRole, nowIso, userId)
            .run();
        } else {
          // First Discord user ever registered automatically becomes Admin if ADMIN_DISCORD_IDS is empty
          const totalUsers = await env.DB.prepare(`SELECT COUNT(*) AS count FROM users`).first<{ count: number }>();
          const role: UserRole = adminIds.has(dUser.id) || (totalUsers?.count ?? 0) === 0 ? 'admin' : 'staff';
          userId = generateToken(8);
          await env.DB.prepare(
            `INSERT INTO users (id, discord_id, username, global_name, avatar_url, role, banned, created_at, last_login_at)
             VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?)`
          )
            .bind(userId, dUser.id, dUser.username, dUser.global_name || dUser.username, avatarUrl, role, nowIso, nowIso)
            .run();
          await writeAudit(env, dUser.username, 'user_registered', dUser.id, `Role: ${role}`);
        }

        const sessionToken = generateToken(32);
        const tokenHash = await sha256Hex(sessionToken);
        const expiresAt = new Date(Date.now() + 7 * 24 * 60 * 60_000).toISOString();

        await env.DB.prepare(
          `INSERT INTO auth_sessions (token_hash, user_id, expires_at, created_at) VALUES (?, ?, ?, ?)`
        )
          .bind(tokenHash, userId, expiresAt, nowIso)
          .run();

        await writeAudit(env, dUser.username, 'discord_login', dUser.id, 'OAuth2 login');

        return Response.redirect(`${returnTo}#token=${encodeURIComponent(sessionToken)}`, 302);
      }

      // ── Current Authenticated Profile ───────────────────────────────────────
      if (path === '/api/auth/me' && method === 'GET') {
        const actor = await resolveActor(request, env);
        return jsonResponse(
          {
            authenticated: !!actor,
            discordOAuthEnabled: !!(env.DISCORD_CLIENT_ID && env.DISCORD_CLIENT_SECRET),
            user: actor,
          },
          200,
          env,
          request
        );
      }

      if (path === '/api/auth/logout' && method === 'POST') {
        const authHeader = request.headers.get('Authorization') || '';
        if (authHeader.startsWith('Bearer ')) {
          const hash = await sha256Hex(authHeader.slice(7).trim());
          await env.DB.prepare(`DELETE FROM auth_sessions WHERE token_hash = ?`).bind(hash).run();
        }
        return jsonResponse({ ok: true }, 200, env, request);
      }

      // ── Public Landing Stats ────────────────────────────────────────────────
      if (path === '/api/stats' && method === 'GET') {
        const [scansRow, detectionsRow, activeRow, rulesRow] = await Promise.all([
          env.DB.prepare(`SELECT COUNT(*) AS count FROM scans`).first<{ count: number }>(),
          env.DB.prepare(`SELECT COALESCE(SUM(detections_count), 0) AS total FROM scans`).first<{ total: number }>(),
          env.DB.prepare(`SELECT COUNT(*) AS count FROM sessions WHERE status IN ('waiting','active','scanning') AND expires_at > ?`)
            .bind(new Date().toISOString())
            .first<{ count: number }>(),
          env.DB.prepare(`SELECT COUNT(*) AS count FROM custom_rules WHERE enabled = 1`).first<{ count: number }>(),
        ]);

        return jsonResponse(
          {
            totalScans: scansRow?.count ?? 0,
            totalDetections: detectionsRow?.total ?? 0,
            activeSessions: activeRow?.count ?? 0,
            activeCustomRules: rulesRow?.count ?? 0,
          },
          200,
          env,
          request
        );
      }

      // ── Admin Panel Endpoints ───────────────────────────────────────────────
      if (path === '/api/admin/overview' && method === 'GET') {
        const actor = await resolveActor(request, env);
        if (!canAdmin(actor)) return jsonResponse({ error: 'Admin role required.' }, 403, env, request);

        const [usersRow, staffRow, scansRow, flaggedRow, detRow, rulesRow, auditsRes] = await Promise.all([
          env.DB.prepare(`SELECT COUNT(*) AS c FROM users`).first<{ c: number }>(),
          env.DB.prepare(`SELECT COUNT(*) AS c FROM users WHERE role IN ('admin','staff') AND banned = 0`).first<{ c: number }>(),
          env.DB.prepare(`SELECT COUNT(*) AS c FROM scans`).first<{ c: number }>(),
          env.DB.prepare(`SELECT COUNT(*) AS c FROM scans WHERE verdict = 'FLAGGED'`).first<{ c: number }>(),
          env.DB.prepare(`SELECT COALESCE(SUM(detections_count), 0) AS t FROM scans`).first<{ t: number }>(),
          env.DB.prepare(`SELECT COUNT(*) AS c FROM custom_rules WHERE enabled = 1`).first<{ c: number }>(),
          env.DB.prepare(`SELECT id, actor, action, target, detail, created_at AS createdAt FROM audit_logs ORDER BY created_at DESC LIMIT 60`).all(),
        ]);

        return jsonResponse(
          {
            stats: {
              totalUsers: usersRow?.c ?? 0,
              activeStaff: staffRow?.c ?? 0,
              totalScans: scansRow?.c ?? 0,
              flaggedScans: flaggedRow?.c ?? 0,
              totalDetections: detRow?.t ?? 0,
              activeRules: rulesRow?.c ?? 0,
            },
            auditLogs: auditsRes.results || [],
          },
          200,
          env,
          request
        );
      }

      if (path === '/api/admin/users' && method === 'GET') {
        const actor = await resolveActor(request, env);
        if (!canAdmin(actor)) return jsonResponse({ error: 'Admin role required.' }, 403, env, request);

        const { results } = await env.DB.prepare(
          `SELECT id, discord_id AS discordId, username, global_name AS globalName, avatar_url AS avatarUrl,
                  role, banned, created_at AS createdAt, last_login_at AS lastLoginAt
           FROM users ORDER BY last_login_at DESC LIMIT 200`
        ).all();
        return jsonResponse({ users: results || [] }, 200, env, request);
      }

      const adminUserMatch = path.match(/^\/api\/admin\/users\/([a-f0-9]{8,32})$/i);
      if (adminUserMatch && method === 'PATCH') {
        const actor = await resolveActor(request, env);
        if (!canAdmin(actor)) return jsonResponse({ error: 'Admin role required.' }, 403, env, request);

        const userId = adminUserMatch[1];
        const body = await readJsonBody<{ role?: UserRole; banned?: boolean }>(request);
        if (!body) return jsonResponse({ error: 'Invalid body' }, 400, env, request);

        if (body.role && ['admin', 'staff', 'viewer'].includes(body.role)) {
          await env.DB.prepare(`UPDATE users SET role = ? WHERE id = ?`).bind(body.role, userId).run();
        }
        if (typeof body.banned === 'boolean') {
          await env.DB.prepare(`UPDATE users SET banned = ? WHERE id = ?`).bind(body.banned ? 1 : 0, userId).run();
          if (body.banned) {
            await env.DB.prepare(`DELETE FROM auth_sessions WHERE user_id = ?`).bind(userId).run();
          }
        }
        await writeAudit(env, actor.username, 'update_user', userId, JSON.stringify(body));
        return jsonResponse({ ok: true }, 200, env, request);
      }

      const adminScanDelMatch = path.match(/^\/api\/admin\/scans\/([a-f0-9]{8,32})$/i);
      if (adminScanDelMatch && method === 'DELETE') {
        const actor = await resolveActor(request, env);
        if (!canAdmin(actor)) return jsonResponse({ error: 'Admin role required.' }, 403, env, request);

        const sid = adminScanDelMatch[1];
        await env.DB.prepare(`DELETE FROM sessions WHERE id = ?`).bind(sid).run();
        await writeAudit(env, actor.username, 'delete_scan', sid, 'Removed scan & findings');
        return jsonResponse({ ok: true }, 200, env, request);
      }

      // ── Create PIN Session (Staff or Admin) ─────────────────────────────────
      if (path === '/api/sessions' && method === 'POST') {
        const actor = await resolveActor(request, env);
        if (!canStaff(actor)) {
          return jsonResponse({ error: 'Unauthorized. Sign in with Discord or Master Token.' }, 401, env, request);
        }

        const body = (await readJsonBody<CreateSessionRequest>(request)) || {};
        const game = body.game && VALID_GAMES.has(body.game) ? body.game : 'FiveM';
        const scanMode = body.scanMode === 'quick' ? 'quick' : 'deep';
        const playerTag = (body.playerTag || '').trim().slice(0, 64);

        const ttlMinutes = Math.max(5, Math.min(120, Number(env.PIN_TTL_MINUTES || 30)));
        const now = new Date();
        const expiresAt = new Date(now.getTime() + ttlMinutes * 60_000);

        const sessionId = generateSessionId();
        const pin = generateNumericPin(6);
        const uploadToken = generateToken(32);

        const [pinHash, uploadTokenHash] = await Promise.all([sha256Hex(pin), sha256Hex(uploadToken)]);

        await env.DB.prepare(
          `INSERT INTO sessions (
            id, pin_hash, pin_display, upload_token_hash, game, scan_mode,
            player_tag, created_by, status, progress_percent, progress_status,
            created_at, expires_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'waiting', 0, 'Waiting for player to enter PIN', ?, ?)`
        )
          .bind(
            sessionId,
            pinHash,
            pin,
            uploadTokenHash,
            game,
            scanMode,
            playerTag,
            actor.username,
            now.toISOString(),
            expiresAt.toISOString()
          )
          .run();

        await writeAudit(env, actor.username, 'create_pin', sessionId, `${game} (${scanMode}) ${playerTag}`);

        return jsonResponse(
          {
            sessionId,
            pin,
            game,
            scanMode,
            playerTag,
            createdBy: actor.username,
            status: 'waiting',
            createdAt: now.toISOString(),
            expiresAt: expiresAt.toISOString(),
          },
          201,
          env,
          request
        );
      }

      // ── List Sessions (Staff/Admin) ─────────────────────────────────────────
      if (path === '/api/sessions' && method === 'GET') {
        const actor = await resolveActor(request, env);
        if (!canStaff(actor)) return jsonResponse({ error: 'Unauthorized' }, 401, env, request);

        const { results } = await env.DB.prepare(
          `SELECT id, pin_display AS pin, game, scan_mode AS scanMode, player_tag AS playerTag,
                  created_by AS createdBy, status, progress_percent AS progressPercent,
                  progress_status AS progressStatus, created_at AS createdAt,
                  expires_at AS expiresAt, completed_at AS completedAt
           FROM sessions ORDER BY created_at DESC LIMIT 50`
        ).all();

        return jsonResponse({ sessions: results || [] }, 200, env, request);
      }

      // ── Verify PIN (Scanner Client) ─────────────────────────────────────────
      if (path === '/api/pins/verify' && method === 'POST') {
        const body = await readJsonBody<VerifyPinRequest>(request);
        const pin = (body?.pin || '').replace(/\D/g, '');
        if (pin.length < 4 || pin.length > 8) {
          return jsonResponse({ error: 'Invalid PIN format.' }, 400, env, request);
        }

        const pinHash = await sha256Hex(pin);
        const session = await env.DB.prepare(
          `SELECT id, game, scan_mode, status, expires_at FROM sessions WHERE pin_hash = ?`
        )
          .bind(pinHash)
          .first<{ id: string; game: string; scan_mode: string; status: string; expires_at: string }>();

        if (!session) return jsonResponse({ error: 'PIN not found or invalid.' }, 404, env, request);
        if (session.status === 'completed') return jsonResponse({ error: 'This PIN was already used.' }, 409, env, request);
        if (new Date(session.expires_at).getTime() < Date.now()) {
          await env.DB.prepare(`UPDATE sessions SET status = 'expired' WHERE id = ?`).bind(session.id).run();
          return jsonResponse({ error: 'This PIN has expired. Request a new PIN from staff.' }, 410, env, request);
        }

        const uploadToken = generateToken(32);
        const uploadTokenHash = await sha256Hex(uploadToken);
        const nowIso = new Date().toISOString();

        await env.DB.prepare(
          `UPDATE sessions
           SET status = 'active', upload_token_hash = ?, activated_at = ?,
               progress_percent = 5, progress_status = 'PIN verified — initializing forensic scanner'
           WHERE id = ?`
        )
          .bind(uploadTokenHash, nowIso, session.id)
          .run();

        const { results: rules } = await env.DB.prepare(
          `SELECT id, rule_type AS ruleType, name, target_process AS targetProcess, game, pattern, severity
           FROM custom_rules
           WHERE enabled = 1 AND (game = 'All' OR game = ?)
           ORDER BY created_at DESC LIMIT 500`
        )
          .bind(session.game)
          .all();

        return jsonResponse(
          {
            sessionId: session.id,
            uploadToken,
            game: session.game,
            scanMode: session.scan_mode,
            customRules: rules || [],
          },
          200,
          env,
          request
        );
      }

      // ── Live Progress Stream (Scanner Client) ───────────────────────────────
      const progressMatch = path.match(/^\/api\/scans\/([a-f0-9]{8,32})\/progress$/i);
      if (progressMatch && method === 'POST') {
        const sessionId = progressMatch[1];
        const auth = await requireUploadToken(request, env, sessionId);
        if (!auth.ok) return jsonResponse({ error: 'Invalid upload token.' }, 401, env, request);

        const body = await readJsonBody<ProgressUpdateRequest>(request);
        if (!body) return jsonResponse({ error: 'Invalid JSON.' }, 400, env, request);

        const percent = Math.max(0, Math.min(99, Math.round(Number(body.percent) || 0)));
        const statusText = (body.status || 'Scanning...').slice(0, 180);
        const nowIso = new Date().toISOString();

        await env.DB.prepare(
          `UPDATE sessions SET status = 'scanning', progress_percent = ?, progress_status = ? WHERE id = ?`
        )
          .bind(percent, statusText, sessionId)
          .run();

        if (Array.isArray(body.findings) && body.findings.length > 0) {
          const stmts = body.findings.slice(0, 100).map((f) => {
            const severity = normalizeSeverity(f.severity);
            const section = normalizeSection(f.section, f.category, f.title);
            const title = (f.title || 'Unnamed Finding').slice(0, 200);
            return env.DB.prepare(
              `INSERT INTO findings (id, session_id, section, severity, title, detail, doc_slug, sha256, device_id, event_time, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
            ).bind(
              generateToken(8),
              sessionId,
              section,
              severity,
              title,
              (f.detail || '').slice(0, 1000),
              (f.docSlug || slugifyDoc(title)).slice(0, 64),
              sanitizeSha256(f.sha256),
              (f.deviceId || '').slice(0, 128),
              String(f.eventTime || f.timestamp || formatUtcTimestamp()).slice(0, 32),
              nowIso
            );
          });
          await env.DB.batch(stmts);
        }

        return jsonResponse({ ok: true, sessionId, percent, status: statusText }, 200, env, request);
      }

      // ── Complete Scan Upload (Scanner Client) ───────────────────────────────
      const completeMatch = path.match(/^\/api\/scans\/([a-f0-9]{8,32})\/complete$/i);
      if (completeMatch && method === 'POST') {
        const sessionId = completeMatch[1];
        const auth = await requireUploadToken(request, env, sessionId);
        if (!auth.ok || !auth.session) return jsonResponse({ error: 'Invalid upload token.' }, 401, env, request);

        const body = await readJsonBody<CompleteScanRequest>(request, 6 * 1024 * 1024);
        if (!body) return jsonResponse({ error: 'Invalid JSON report.' }, 400, env, request);

        const nowIso = new Date().toISOString();
        const game = body.game || String(auth.session.game || 'FiveM');
        const scanMode = body.scanMode || String(auth.session.scan_mode || 'deep');

        const incoming = Array.isArray(body.findings) ? body.findings : [];
        if (incoming.length > 0) {
          await env.DB.prepare(`DELETE FROM findings WHERE session_id = ?`).bind(sessionId).run();
        }

        const normalizedFindings = incoming.slice(0, 1500).map((f) => {
          const severity = normalizeSeverity(f.severity);
          const section = normalizeSection(f.section, f.category, f.title);
          const title = (f.title || 'Unnamed Finding').slice(0, 200);
          return {
            id: generateToken(8),
            section,
            severity,
            title,
            detail: (f.detail || '').slice(0, 1000),
            docSlug: (f.docSlug || slugifyDoc(title)).slice(0, 64),
            sha256: sanitizeSha256(f.sha256),
            deviceId: (f.deviceId || '').slice(0, 128),
            eventTime: String(f.eventTime || f.timestamp || formatUtcTimestamp()).slice(0, 32),
          };
        });

        for (let i = 0; i < normalizedFindings.length; i += 80) {
          const chunk = normalizedFindings.slice(i, i + 80);
          await env.DB.batch(
            chunk.map((f) =>
              env.DB.prepare(
                `INSERT INTO findings (id, session_id, section, severity, title, detail, doc_slug, sha256, device_id, event_time, created_at)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
              ).bind(
                f.id,
                sessionId,
                f.section,
                f.severity,
                f.title,
                f.detail,
                f.docSlug,
                f.sha256,
                f.deviceId,
                f.eventTime,
                nowIso
              )
            )
          );
        }

        const counts = await env.DB.prepare(
          `SELECT
             SUM(CASE WHEN severity = 'detection' THEN 1 ELSE 0 END) AS detections,
             SUM(CASE WHEN severity = 'warning' THEN 1 ELSE 0 END) AS warnings,
             SUM(CASE WHEN severity = 'info' THEN 1 ELSE 0 END) AS info,
             COUNT(*) AS total
           FROM findings WHERE session_id = ?`
        )
          .bind(sessionId)
          .first<{ detections: number; warnings: number; info: number; total: number }>();

        const detCount = counts?.detections ?? 0;
        const warnCount = counts?.warnings ?? 0;
        const infoCount = counts?.info ?? 0;
        const totalCount = counts?.total ?? 0;
        const verdict = detCount > 0 ? 'FLAGGED' : warnCount > 0 ? 'REVIEW' : 'CLEAN';

        await env.DB.batch([
          env.DB.prepare(
            `INSERT OR REPLACE INTO scans (
              session_id, game, scan_mode, verdict,
              detections_count, warnings_count, info_count, total_count,
              started_at, completed_at, duration_ms, is_admin,
              windows_version, windows_build, windows_installed,
              pc_start_time, user_logon_time, serial_number, proxy_vpn,
              machine_name, user_name, test_signing, kernel_debug,
              secure_boot, core_isolation, raw_meta_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
          ).bind(
            sessionId,
            game,
            scanMode,
            verdict,
            detCount,
            warnCount,
            infoCount,
            totalCount,
            body.startedAtUtc || nowIso,
            body.completedAtUtc || nowIso,
            Math.max(0, Math.round(Number(body.durationMs) || 0)),
            body.isAdmin ? 1 : 0,
            (body.windowsVersion || '').slice(0, 128),
            (body.windowsBuild || '').slice(0, 64),
            (body.windowsInstalled || body.installDate || '').slice(0, 64),
            (body.pcStartTime || body.bootTime || '').slice(0, 64),
            (body.userLogonTime || '').slice(0, 64),
            (body.serialNumber || '').slice(0, 128),
            (body.proxyVpn || 'Not found').slice(0, 128),
            (body.machineName || '').slice(0, 128),
            (body.userName || '').slice(0, 128),
            body.testSigningEnabled ? 1 : 0,
            body.kernelDebugEnabled ? 1 : 0,
            body.secureBootEnabled === false ? 0 : 1,
            body.coreIsolationEnabled === false ? 0 : 1,
            JSON.stringify({ services: body.services || [], warnings: body.warnings || [], meta: body.meta || {} }).slice(0, 65000)
          ),
          env.DB.prepare(
            `UPDATE sessions
             SET status = 'completed', progress_percent = 100,
                 progress_status = 'Scan complete', completed_at = ?
             WHERE id = ?`
          ).bind(nowIso, sessionId),
        ]);

        return jsonResponse(
          {
            ok: true,
            sessionId,
            verdict,
            counts: { detections: detCount, warnings: warnCount, info: infoCount, total: totalCount },
          },
          200,
          env,
          request
        );
      }

      // ── Get Scan Report (Shareable Link) ────────────────────────────────────
      const scanGetMatch = path.match(/^\/api\/scans\/([a-f0-9]{8,32})$/i);
      if (scanGetMatch && method === 'GET') {
        const sessionId = scanGetMatch[1];

        const [session, scan, findingsRes] = await Promise.all([
          env.DB.prepare(
            `SELECT id, game, scan_mode AS scanMode, player_tag AS playerTag, created_by AS createdBy,
                    status, progress_percent AS progressPercent, progress_status AS progressStatus,
                    created_at AS createdAt, completed_at AS completedAt
             FROM sessions WHERE id = ?`
          )
            .bind(sessionId)
            .first<Record<string, unknown>>(),
          env.DB.prepare(`SELECT * FROM scans WHERE session_id = ?`).bind(sessionId).first<Record<string, unknown>>(),
          env.DB.prepare(
            `SELECT id, section, severity, title, detail, doc_slug AS docSlug,
                    sha256, device_id AS deviceId, event_time AS eventTime
             FROM findings WHERE session_id = ?
             ORDER BY CASE severity WHEN 'detection' THEN 0 WHEN 'warning' THEN 1 ELSE 2 END, event_time DESC`
          )
            .bind(sessionId)
            .all(),
        ]);

        if (!session) return jsonResponse({ error: 'Scan session not found.' }, 404, env, request);
        return jsonResponse({ session, scan: scan || null, findings: findingsRes.results || [] }, 200, env, request);
      }

      // ── Update Staff Notes ──────────────────────────────────────────────────
      const notesMatch = path.match(/^\/api\/scans\/([a-f0-9]{8,32})\/notes$/i);
      if (notesMatch && method === 'PATCH') {
        const actor = await resolveActor(request, env);
        if (!canStaff(actor)) return jsonResponse({ error: 'Unauthorized' }, 401, env, request);
        const sessionId = notesMatch[1];
        const body = await readJsonBody<{ notes?: string }>(request);
        const notes = (body?.notes || '').slice(0, 4000);
        await env.DB.prepare(`UPDATE scans SET notes = ? WHERE session_id = ?`).bind(notes, sessionId).run();
        await writeAudit(env, actor.username, 'update_notes', sessionId, `${notes.length} chars`);
        return jsonResponse({ ok: true, sessionId, notes }, 200, env, request);
      }

      // ── List Completed Scans ────────────────────────────────────────────────
      if (path === '/api/scans' && method === 'GET') {
        const actor = await resolveActor(request, env);
        if (!canStaff(actor)) return jsonResponse({ error: 'Unauthorized' }, 401, env, request);

        const gameFilter = url.searchParams.get('game') || '';
        const verdictFilter = url.searchParams.get('verdict') || '';
        const limit = Math.max(1, Math.min(100, Number(url.searchParams.get('limit') || 60)));

        let query = `
          SELECT s.session_id AS sessionId, s.game, s.scan_mode AS scanMode, s.verdict,
                 s.detections_count AS detectionsCount, s.warnings_count AS warningsCount,
                 s.info_count AS infoCount, s.total_count AS totalCount,
                 s.completed_at AS completedAt, s.machine_name AS machineName,
                 s.user_name AS userName, sess.player_tag AS playerTag, sess.created_by AS createdBy
          FROM scans s
          LEFT JOIN sessions sess ON sess.id = s.session_id
          WHERE 1 = 1
        `;
        const binds: unknown[] = [];
        if (gameFilter && gameFilter !== 'All') {
          query += ` AND s.game = ?`;
          binds.push(gameFilter);
        }
        if (verdictFilter && verdictFilter !== 'All') {
          query += ` AND s.verdict = ?`;
          binds.push(verdictFilter);
        }
        query += ` ORDER BY s.completed_at DESC LIMIT ?`;
        binds.push(limit);

        const { results } = await env.DB.prepare(query).bind(...binds).all();
        return jsonResponse({ scans: results || [] }, 200, env, request);
      }

      // ── Custom Rules CRUD + Bulk Import ─────────────────────────────────────
      if (path === '/api/rules' && method === 'GET') {
        const actor = await resolveActor(request, env);
        if (!canStaff(actor)) return jsonResponse({ error: 'Unauthorized' }, 401, env, request);

        const { results } = await env.DB.prepare(
          `SELECT id, rule_type AS ruleType, name, target_process AS targetProcess,
                  game, pattern, severity, enabled, created_at AS createdAt
           FROM custom_rules ORDER BY created_at DESC LIMIT 500`
        ).all();
        return jsonResponse({ rules: results || [] }, 200, env, request);
      }

      if (path === '/api/rules' && method === 'POST') {
        const actor = await resolveActor(request, env);
        if (!canStaff(actor)) return jsonResponse({ error: 'Unauthorized' }, 401, env, request);

        const body = await readJsonBody<CustomRuleInput>(request);
        if (!body || !body.name?.trim() || !body.pattern?.trim()) {
          return jsonResponse({ error: 'Rule name and pattern are required.' }, 400, env, request);
        }
        const ruleType = ['string', 'amcache_hash', 'yara', 'mft'].includes(body.ruleType) ? body.ruleType : 'string';
        const severity = body.severity === 'warning' ? 'warning' : 'detection';
        const id = generateToken(8);
        const nowIso = new Date().toISOString();

        await env.DB.prepare(
          `INSERT INTO custom_rules (id, rule_type, name, target_process, game, pattern, severity, enabled, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?)`
        )
          .bind(
            id,
            ruleType,
            body.name.trim().slice(0, 120),
            (body.targetProcess || 'any').trim().slice(0, 64),
            (body.game || 'All').trim().slice(0, 64),
            body.pattern.trim().slice(0, 4000),
            severity,
            nowIso
          )
          .run();

        await writeAudit(env, actor.username, 'add_rule', id, `${ruleType}: ${body.name}`);
        return jsonResponse({ ok: true, id }, 201, env, request);
      }

      if (path === '/api/rules/bulk' && method === 'POST') {
        const actor = await resolveActor(request, env);
        if (!canAdmin(actor)) return jsonResponse({ error: 'Admin role required.' }, 403, env, request);

        const body = await readJsonBody<{
          ruleType?: 'string' | 'amcache_hash' | 'yara' | 'mft';
          targetProcess?: string;
          game?: string;
          severity?: 'detection' | 'warning';
          lines?: string;
        }>(request);

        const rawLines = (body?.lines || '').split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
        const ruleType = ['string', 'amcache_hash', 'yara', 'mft'].includes(body?.ruleType || '')
          ? body!.ruleType!
          : 'string';
        const target = (body?.targetProcess || 'any').slice(0, 64);
        const game = (body?.game || 'All').slice(0, 64);
        const severity = body?.severity === 'warning' ? 'warning' : 'detection';
        const nowIso = new Date().toISOString();

        const entries: Array<{ name: string; pattern: string }> = [];
        for (const line of rawLines.slice(0, 200)) {
          const idx = line.indexOf(':::');
          if (idx > 0) {
            const name = line.slice(0, idx).trim();
            const pattern = line.slice(idx + 3).trim();
            if (name && pattern) entries.push({ name, pattern });
          } else if (line.length >= 4) {
            entries.push({ name: line.slice(0, 60), pattern: line });
          }
        }

        for (let i = 0; i < entries.length; i += 50) {
          const chunk = entries.slice(i, i + 50);
          await env.DB.batch(
            chunk.map((e) =>
              env.DB.prepare(
                `INSERT INTO custom_rules (id, rule_type, name, target_process, game, pattern, severity, enabled, created_at)
                 VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?)`
              ).bind(generateToken(8), ruleType, e.name.slice(0, 120), target, game, e.pattern.slice(0, 2000), severity, nowIso)
            )
          );
        }

        await writeAudit(env, actor.username, 'bulk_import_rules', target, `Imported ${entries.length} rules`);
        return jsonResponse({ ok: true, imported: entries.length }, 201, env, request);
      }

      const ruleDeleteMatch = path.match(/^\/api\/rules\/([a-f0-9]{8,32})$/i);
      if (ruleDeleteMatch && method === 'DELETE') {
        const actor = await resolveActor(request, env);
        if (!canStaff(actor)) return jsonResponse({ error: 'Unauthorized' }, 401, env, request);
        await env.DB.prepare(`DELETE FROM custom_rules WHERE id = ?`).bind(ruleDeleteMatch[1]).run();
        await writeAudit(env, actor.username, 'delete_rule', ruleDeleteMatch[1], '');
        return jsonResponse({ ok: true }, 200, env, request);
      }

      return jsonResponse({ error: 'Not found' }, 404, env, request);
    } catch (err) {
      console.error(JSON.stringify({ event: 'unhandled_error', path, method, message: String(err) }));
      return jsonResponse({ error: 'Internal server error' }, 500, env, request);
    }
  },
} satisfies ExportedHandler<Env>;
