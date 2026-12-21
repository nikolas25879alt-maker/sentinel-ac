// worker/src/index.ts
// SentinelAC Cloudflare Workers Pure REST API v3.9.0
// Admin Token Auth only (zero Discord OAuth, zero Discord webhooks)

import {
  generateNumericPin,
  generateSessionId,
  generateToken,
  sha256Hex,
  timingSafeEqualStrings,
} from './crypto';
import type {
  CompleteScanRequest,
  CreateSessionRequest,
  CustomRuleInput,
  Env,
  FindingSection,
  FindingSeverity,
  IncomingFinding,
  ProgressUpdateRequest,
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
  if (contentLength && Number(contentLength) > maxBytes) return null;
  try {
    return (await request.json()) as T;
  } catch {
    return null;
  }
}

async function isAdmin(request: Request, env: Env): Promise<boolean> {
  if (!env.ADMIN_TOKEN) return false;
  const authHeader = request.headers.get('Authorization') || '';
  if (!authHeader.startsWith('Bearer ')) return false;
  const provided = authHeader.slice(7).trim();
  if (!provided) return false;
  return timingSafeEqualStrings(provided, env.ADMIN_TOKEN);
}

async function writeAudit(env: Env, action: string, target = '', detail = ''): Promise<void> {
  try {
    await env.DB.prepare(
      `INSERT INTO audit_logs (id, actor, action, target, detail, created_at)
       VALUES (?, 'Admin', ?, ?, ?, ?)`
    )
      .bind(generateToken(8), action.slice(0, 64), target.slice(0, 128), detail.slice(0, 400), new Date().toISOString())
      .run();
  } catch {}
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
    text.includes('rpf') ||
    text.includes('unsigned driver') ||
    text.includes('deleted driver') ||
    text.includes('asar')
  ) {
    return 'cheats';
  }
  if (text.includes('defender') || text.includes('quarantine') || text.includes('mpthreat')) return 'defender';
  if (text.includes('usb') || text.includes('device') || text.includes('drive') || text.includes('disconnected')) return 'devices';
  if (text.includes('account') || text.includes('steam') || text.includes('discord') || text.includes('alt') || text.includes('epic') || text.includes('r6') || text.includes('minecraft')) return 'accounts';
  if (
    text.includes('suspicious') ||
    text.includes('unsigned') ||
    text.includes('packed') ||
    text.includes('obfuscat') ||
    text.includes('disguised pe') ||
    text.includes('vulnerable driver') ||
    text.includes('crashed') ||
    text.includes('yara')
  ) {
    return 'suspicious';
  }
  if (text.includes('system') || text.includes('windows') || text.includes('serial') || text.includes('logon') || text.includes('boot') || text.includes('vpn') || text.includes('anydesk') || text.includes('time changed')) return 'system';
  return 'indications';
}

function slugifyDoc(title: string): string {
  return title
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 64);
}

function formatUtcTimestamp(date = new Date()): string {
  return date.toISOString().replace('T', ' ').slice(0, 19);
}

function sanitizeSha256(raw?: string): string {
  if (!raw) return '';
  const cleaned = raw.trim().toLowerCase();
  return /^[a-f0-9]{64}$/.test(cleaned) ? cleaned : '';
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
      // ── Health & Auth Verify ────────────────────────────────────────────────
      if (path === '/api/health' && method === 'GET') {
        return jsonResponse(
          { ok: true, service: 'sentinel-ac-api', version: '3.9.0', timestamp: new Date().toISOString() },
          200,
          env,
          request
        );
      }

      if (path === '/api/auth/verify' && method === 'GET') {
        const ok = await isAdmin(request, env);
        return jsonResponse({ authenticated: ok, role: ok ? 'admin' : null }, ok ? 200 : 401, env, request);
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

      // ── Admin Overview & Scan Deletion ──────────────────────────────────────
      if (path === '/api/admin/overview' && method === 'GET') {
        if (!(await isAdmin(request, env))) return jsonResponse({ error: 'Invalid Admin Token.' }, 401, env, request);

        const [scansRow, flaggedRow, detRow, rulesRow, activeRow, auditsRes] = await Promise.all([
          env.DB.prepare(`SELECT COUNT(*) AS c FROM scans`).first<{ c: number }>(),
          env.DB.prepare(`SELECT COUNT(*) AS c FROM scans WHERE verdict = 'FLAGGED'`).first<{ c: number }>(),
          env.DB.prepare(`SELECT COALESCE(SUM(detections_count), 0) AS t FROM scans`).first<{ t: number }>(),
          env.DB.prepare(`SELECT COUNT(*) AS c FROM custom_rules WHERE enabled = 1`).first<{ c: number }>(),
          env.DB.prepare(`SELECT COUNT(*) AS c FROM sessions WHERE status IN ('waiting','active','scanning') AND expires_at > ?`)
            .bind(new Date().toISOString())
            .first<{ c: number }>(),
          env.DB.prepare(`SELECT id, actor, action, target, detail, created_at AS createdAt FROM audit_logs ORDER BY created_at DESC LIMIT 80`).all(),
        ]);

        return jsonResponse(
          {
            stats: {
              activeSessions: activeRow?.c ?? 0,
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

      const adminScanDelMatch = path.match(/^\/api\/admin\/scans\/([a-f0-9]{8,32})$/i);
      if (adminScanDelMatch && method === 'DELETE') {
        if (!(await isAdmin(request, env))) return jsonResponse({ error: 'Invalid Admin Token.' }, 401, env, request);
        const sid = adminScanDelMatch[1];
        await env.DB.prepare(`DELETE FROM sessions WHERE id = ?`).bind(sid).run();
        await writeAudit(env, 'delete_scan', sid, 'Removed scan & findings');
        return jsonResponse({ ok: true }, 200, env, request);
      }

      // ── Create 6-Digit PIN Session ──────────────────────────────────────────
      if (path === '/api/sessions' && method === 'POST') {
        if (!(await isAdmin(request, env))) return jsonResponse({ error: 'Invalid Admin Token.' }, 401, env, request);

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
          ) VALUES (?, ?, ?, ?, ?, ?, ?, 'Admin', 'waiting', 0, 'Waiting for player to enter PIN', ?, ?)`
        )
          .bind(sessionId, pinHash, pin, uploadTokenHash, game, scanMode, playerTag, now.toISOString(), expiresAt.toISOString())
          .run();

        await writeAudit(env, 'create_pin', sessionId, `${game} (${scanMode}) ${playerTag}`);

        return jsonResponse(
          { sessionId, pin, game, scanMode, playerTag, status: 'waiting', createdAt: now.toISOString(), expiresAt: expiresAt.toISOString() },
          201,
          env,
          request
        );
      }

      if (path === '/api/sessions' && method === 'GET') {
        if (!(await isAdmin(request, env))) return jsonResponse({ error: 'Unauthorized' }, 401, env, request);
        const { results } = await env.DB.prepare(
          `SELECT id, pin_display AS pin, game, scan_mode AS scanMode, player_tag AS playerTag,
                  status, progress_percent AS progressPercent, progress_status AS progressStatus,
                  created_at AS createdAt, expires_at AS expiresAt, completed_at AS completedAt
           FROM sessions ORDER BY created_at DESC LIMIT 50`
        ).all();
        return jsonResponse({ sessions: results || [] }, 200, env, request);
      }

      // ── Verify PIN (Scanner Client) ─────────────────────────────────────────
      if (path === '/api/pins/verify' && method === 'POST') {
        const body = await readJsonBody<VerifyPinRequest>(request);
        const pin = (body?.pin || '').replace(/\D/g, '');
        if (pin.length < 4 || pin.length > 8) return jsonResponse({ error: 'Invalid PIN format.' }, 400, env, request);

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
          return jsonResponse({ error: 'This PIN has expired. Request a new PIN.' }, 410, env, request);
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
           FROM custom_rules WHERE enabled = 1 AND (game = 'All' OR game = ?)
           ORDER BY created_at DESC LIMIT 500`
        )
          .bind(session.game)
          .all();

        return jsonResponse(
          { sessionId: session.id, uploadToken, game: session.game, scanMode: session.scan_mode, customRules: rules || [] },
          200,
          env,
          request
        );
      }

      // ── Live Progress Stream ────────────────────────────────────────────────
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

      // ── Complete Scan Upload ────────────────────────────────────────────────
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
              ).bind(f.id, sessionId, f.section, f.severity, f.title, f.detail, f.docSlug, f.sha256, f.deviceId, f.eventTime, nowIso)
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
          { ok: true, sessionId, verdict, counts: { detections: detCount, warnings: warnCount, info: infoCount, total: totalCount } },
          200,
          env,
          request
        );
      }

      // ── Get Scan Report ─────────────────────────────────────────────────────
      const scanGetMatch = path.match(/^\/api\/scans\/([a-f0-9]{8,32})$/i);
      if (scanGetMatch && method === 'GET') {
        const sessionId = scanGetMatch[1];
        const [session, scan, findingsRes] = await Promise.all([
          env.DB.prepare(
            `SELECT id, game, scan_mode AS scanMode, player_tag AS playerTag, status,
                    progress_percent AS progressPercent, progress_status AS progressStatus,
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

      // ── Notes & Scan List ───────────────────────────────────────────────────
      const notesMatch = path.match(/^\/api\/scans\/([a-f0-9]{8,32})\/notes$/i);
      if (notesMatch && method === 'PATCH') {
        if (!(await isAdmin(request, env))) return jsonResponse({ error: 'Unauthorized' }, 401, env, request);
        const body = await readJsonBody<{ notes?: string }>(request);
        const notes = (body?.notes || '').slice(0, 4000);
        await env.DB.prepare(`UPDATE scans SET notes = ? WHERE session_id = ?`).bind(notes, notesMatch[1]).run();
        await writeAudit(env, 'update_notes', notesMatch[1], `${notes.length} chars`);
        return jsonResponse({ ok: true, sessionId: notesMatch[1], notes }, 200, env, request);
      }

      if (path === '/api/scans' && method === 'GET') {
        if (!(await isAdmin(request, env))) return jsonResponse({ error: 'Unauthorized' }, 401, env, request);
        const gameFilter = url.searchParams.get('game') || '';
        const verdictFilter = url.searchParams.get('verdict') || '';
        const limit = Math.max(1, Math.min(100, Number(url.searchParams.get('limit') || 60)));

        let query = `
          SELECT s.session_id AS sessionId, s.game, s.scan_mode AS scanMode, s.verdict,
                 s.detections_count AS detectionsCount, s.warnings_count AS warningsCount,
                 s.info_count AS infoCount, s.total_count AS totalCount,
                 s.completed_at AS completedAt, s.machine_name AS machineName,
                 s.user_name AS userName, sess.player_tag AS playerTag
          FROM scans s
          LEFT JOIN sessions sess ON sess.id = s.session_id
          WHERE 1 = 1
        `;
        const binds: unknown[] = [];
        if (gameFilter && gameFilter !== 'All') { query += ` AND s.game = ?`; binds.push(gameFilter); }
        if (verdictFilter && verdictFilter !== 'All') { query += ` AND s.verdict = ?`; binds.push(verdictFilter); }
        query += ` ORDER BY s.completed_at DESC LIMIT ?`;
        binds.push(limit);

        const { results } = await env.DB.prepare(query).bind(...binds).all();
        return jsonResponse({ scans: results || [] }, 200, env, request);
      }

      // ── Custom Rules CRUD + Bulk Import ─────────────────────────────────────
      if (path === '/api/rules' && method === 'GET') {
        if (!(await isAdmin(request, env))) return jsonResponse({ error: 'Unauthorized' }, 401, env, request);
        const { results } = await env.DB.prepare(
          `SELECT id, rule_type AS ruleType, name, target_process AS targetProcess,
                  game, pattern, severity, enabled, created_at AS createdAt
           FROM custom_rules ORDER BY created_at DESC LIMIT 500`
        ).all();
        return jsonResponse({ rules: results || [] }, 200, env, request);
      }

      if (path === '/api/rules' && method === 'POST') {
        if (!(await isAdmin(request, env))) return jsonResponse({ error: 'Unauthorized' }, 401, env, request);
        const body = await readJsonBody<CustomRuleInput>(request);
        if (!body || !body.name?.trim() || !body.pattern?.trim()) {
          return jsonResponse({ error: 'Rule name and pattern are required.' }, 400, env, request);
        }
        const ruleType = ['string', 'amcache_hash', 'yara', 'mft'].includes(body.ruleType) ? body.ruleType : 'string';
        const severity = body.severity === 'warning' ? 'warning' : 'detection';
        const id = generateToken(8);
        await env.DB.prepare(
          `INSERT INTO custom_rules (id, rule_type, name, target_process, game, pattern, severity, enabled, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?)`
        )
          .bind(id, ruleType, body.name.trim().slice(0, 120), (body.targetProcess || 'any').trim().slice(0, 64), (body.game || 'All').trim().slice(0, 64), body.pattern.trim().slice(0, 4000), severity, new Date().toISOString())
          .run();
        await writeAudit(env, 'add_rule', id, `${ruleType}: ${body.name}`);
        return jsonResponse({ ok: true, id }, 201, env, request);
      }

      if (path === '/api/rules/bulk' && method === 'POST') {
        if (!(await isAdmin(request, env))) return jsonResponse({ error: 'Unauthorized' }, 401, env, request);
        const body = await readJsonBody<{
          ruleType?: 'string' | 'amcache_hash' | 'yara' | 'mft';
          targetProcess?: string;
          game?: string;
          severity?: 'detection' | 'warning';
          lines?: string;
        }>(request);

        const rawLines = (body?.lines || '').split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
        const ruleType = ['string', 'amcache_hash', 'yara', 'mft'].includes(body?.ruleType || '') ? body!.ruleType! : 'string';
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
        await writeAudit(env, 'bulk_import_rules', target, `Imported ${entries.length} rules`);
        return jsonResponse({ ok: true, imported: entries.length }, 201, env, request);
      }

      const ruleDeleteMatch = path.match(/^\/api\/rules\/([a-f0-9]{8,32})$/i);
      if (ruleDeleteMatch && method === 'DELETE') {
        if (!(await isAdmin(request, env))) return jsonResponse({ error: 'Unauthorized' }, 401, env, request);
        await env.DB.prepare(`DELETE FROM custom_rules WHERE id = ?`).bind(ruleDeleteMatch[1]).run();
        await writeAudit(env, 'delete_rule', ruleDeleteMatch[1], '');
        return jsonResponse({ ok: true }, 200, env, request);
      }

      return jsonResponse({ error: 'Not found' }, 404, env, request);
    } catch (err) {
      console.error(JSON.stringify({ event: 'unhandled_error', path, method, message: String(err) }));
      return jsonResponse({ error: 'Internal server error' }, 500, env, request);
    }
  },
} satisfies ExportedHandler<Env>;
