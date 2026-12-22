// worker/src/index.ts
// Scripty Checker Cloudflare Workers Pure REST API v5.0.0
// Admin Token Auth only (zero Discord OAuth, zero Discord webhooks)

import {
  generateNumericPin,
  generateSessionId,
  generateToken,
  hashRateLimitKey,
  sha256Hex,
  timingSafeEqualStrings,
} from './crypto';
import type {
  CompleteScanRequest,
  CreateSessionRequest,
  CustomRuleInput,
  Env,
  ExportFindingRow,
  FindingSection,
  FindingSeverity,
  IncomingFinding,
  NormalizedFinding,
  ProgressUpdateRequest,
  RateLimitRow,
  RuleType,
  UpdateRuleInput,
  VerifyPinRequest,
} from './types';

const API_VERSION = '5.1.0';
const PIN_RATE_LIMIT_MAX_FAILS = 10;
const PIN_RATE_LIMIT_WINDOW_MS = 15 * 60 * 1000; // 15 minutes

const VALID_SECTIONS = new Set<FindingSection>([
  'cheats',
  'indications',
  'suspicious',
  'defender',
  'devices',
  'system',
  'accounts',
]);

const VALID_RULE_TYPES = new Set<RuleType>(['string', 'amcache_hash', 'yara', 'mft']);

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

const SEVERITY_RANK: Record<FindingSeverity, number> = {
  info: 0,
  warning: 1,
  detection: 2,
};

function securityHeaders(): Record<string, string> {
  return {
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'no-referrer',
    'X-Frame-Options': 'DENY',
    'Permissions-Policy': 'geolocation=(), microphone=(), camera=()',
  };
}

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

  const headers: Record<string, string> = {
    'Access-Control-Allow-Origin': allowOrigin,
    'Access-Control-Allow-Methods': 'GET, POST, PATCH, DELETE, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type, Content-Encoding, Authorization, X-Upload-Token',
    'Access-Control-Expose-Headers': 'Content-Disposition, Retry-After',
    'Access-Control-Max-Age': '86400',
  };
  if (allowOrigin !== '*') {
    headers['Vary'] = 'Origin';
  }
  return headers;
}

function jsonResponse(
  data: unknown,
  status: number,
  env: Env,
  request: Request,
  extraHeaders?: Record<string, string>
): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
      ...securityHeaders(),
      ...corsHeaders(env, request),
      ...(extraHeaders || {}),
    },
  });
}

async function readStreamWithLimit(
  stream: ReadableStream<Uint8Array>,
  maxBytes: number
): Promise<Uint8Array | null> {
  const reader = stream.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;
      total += value.byteLength;
      if (total > maxBytes) {
        try {
          await reader.cancel();
        } catch {}
        return null;
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }

  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return out;
}

async function readJsonBody<T>(
  request: Request,
  maxBytes = 4 * 1024 * 1024
): Promise<{ ok: true; data: T } | { ok: false; status: number; error: string }> {
  const contentLength = request.headers.get('Content-Length');
  const contentEncoding = (request.headers.get('Content-Encoding') || '').toLowerCase();
  const isGzip = contentEncoding.split(',').some((p) => p.trim() === 'gzip');

  // Guard compressed or raw Content-Length upfront
  if (contentLength) {
    const declared = Number(contentLength);
    if (Number.isFinite(declared) && declared > maxBytes) {
      return { ok: false, status: 413, error: 'Payload too large.' };
    }
  }

  if (!request.body) {
    return { ok: false, status: 400, error: 'Empty request body.' };
  }

  try {
    let bodyStream: ReadableStream<Uint8Array> = request.body;
    if (isGzip) {
      bodyStream = request.body.pipeThrough(new DecompressionStream('gzip'));
    }

    const bytes = await readStreamWithLimit(bodyStream, maxBytes);
    if (!bytes) {
      return { ok: false, status: 413, error: 'Payload exceeds maximum allowed size.' };
    }
    if (bytes.byteLength === 0) {
      return { ok: false, status: 400, error: 'Empty request body.' };
    }

    const text = new TextDecoder('utf-8').decode(bytes);
    return { ok: true, data: JSON.parse(text) as T };
  } catch {
    return { ok: false, status: 400, error: isGzip ? 'Invalid gzip or JSON payload.' : 'Invalid JSON payload.' };
  }
}

function getClientIp(request: Request): string {
  const cfIp = request.headers.get('CF-Connecting-IP')?.trim();
  if (cfIp) return cfIp;
  const xff = request.headers.get('X-Forwarded-For')?.split(',')[0]?.trim();
  if (xff) return xff;
  return 'unknown';
}

async function checkPinRateLimit(
  env: Env,
  key: string,
  nowMs: number
): Promise<{ blocked: boolean; retryAfterSeconds: number; attempts: number }> {
  const row = await env.DB.prepare(
    `SELECT key, attempts, window_start, updated_at FROM rate_limits WHERE key = ?`
  )
    .bind(key)
    .first<RateLimitRow>();

  if (!row) return { blocked: false, retryAfterSeconds: 0, attempts: 0 };

  const elapsed = nowMs - row.window_start;
  if (elapsed >= PIN_RATE_LIMIT_WINDOW_MS) {
    return { blocked: false, retryAfterSeconds: 0, attempts: 0 };
  }

  if (row.attempts >= PIN_RATE_LIMIT_MAX_FAILS) {
    const remainingMs = PIN_RATE_LIMIT_WINDOW_MS - elapsed;
    return {
      blocked: true,
      retryAfterSeconds: Math.max(1, Math.ceil(remainingMs / 1000)),
      attempts: row.attempts,
    };
  }

  return { blocked: false, retryAfterSeconds: 0, attempts: row.attempts };
}

async function recordPinFailure(env: Env, key: string, nowMs: number): Promise<void> {
  const nowIso = new Date(nowMs).toISOString();
  const windowCutoff = nowMs - PIN_RATE_LIMIT_WINDOW_MS;

  try {
    const existing = await env.DB.prepare(
      `SELECT attempts, window_start FROM rate_limits WHERE key = ?`
    )
      .bind(key)
      .first<{ attempts: number; window_start: number }>();

    if (!existing || nowMs - existing.window_start >= PIN_RATE_LIMIT_WINDOW_MS) {
      await env.DB.prepare(
        `INSERT INTO rate_limits (key, attempts, window_start, updated_at)
         VALUES (?, 1, ?, ?)
         ON CONFLICT(key) DO UPDATE SET attempts = 1, window_start = excluded.window_start, updated_at = excluded.updated_at`
      )
        .bind(key, nowMs, nowIso)
        .run();
    } else {
      await env.DB.prepare(
        `UPDATE rate_limits SET attempts = attempts + 1, updated_at = ? WHERE key = ?`
      )
        .bind(nowIso, key)
        .run();
    }

    // Opportunistic cleanup of expired windows
    await env.DB.prepare(`DELETE FROM rate_limits WHERE window_start < ?`).bind(windowCutoff).run();
  } catch {}
}

async function clearPinRateLimit(env: Env, key: string): Promise<void> {
  try {
    await env.DB.prepare(`DELETE FROM rate_limits WHERE key = ?`).bind(key).run();
  } catch {}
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
  if (text.includes('usb') || text.includes('pcie') || text.includes('device') || text.includes('drive') || text.includes('disconnected')) {
    return 'devices';
  }
  if (
    text.includes('account') ||
    text.includes('steam') ||
    text.includes('discord') ||
    text.includes('alt') ||
    text.includes('epic') ||
    text.includes('r6') ||
    text.includes('ubisoft') ||
    text.includes('minecraft')
  ) {
    return 'accounts';
  }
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
  if (
    text.includes('system') ||
    text.includes('windows') ||
    text.includes('serial') ||
    text.includes('logon') ||
    text.includes('boot') ||
    text.includes('vpn') ||
    text.includes('anydesk') ||
    text.includes('time changed')
  ) {
    return 'system';
  }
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

function normalizeAndDedupeFindings(incoming: IncomingFinding[], maxCount: number): NormalizedFinding[] {
  const dedupMap = new Map<string, NormalizedFinding>();

  for (const raw of incoming) {
    if (!raw || typeof raw !== 'object') continue;
    const severity = normalizeSeverity(raw.severity);
    const section = normalizeSection(raw.section, raw.category, raw.title);
    const title = String(raw.title || 'Unnamed Finding').trim().slice(0, 200) || 'Unnamed Finding';
    const detail = String(raw.detail || '').trim().slice(0, 1000);
    const docSlug = String(raw.docSlug || slugifyDoc(title)).trim().slice(0, 64);
    const sha256 = sanitizeSha256(raw.sha256);
    const deviceId = String(raw.deviceId || '').trim().slice(0, 128);
    const eventTime = String(raw.eventTime || raw.timestamp || formatUtcTimestamp()).trim().slice(0, 32);

    const key = `${title}\u0000${detail}`;
    const existing = dedupMap.get(key);
    if (!existing) {
      if (dedupMap.size >= maxCount) continue;
      dedupMap.set(key, {
        id: generateToken(8),
        section,
        severity,
        title,
        detail,
        docSlug,
        sha256,
        deviceId,
        eventTime,
      });
    } else {
      if (SEVERITY_RANK[severity] > SEVERITY_RANK[existing.severity]) {
        existing.severity = severity;
      }
      if (!existing.sha256 && sha256) existing.sha256 = sha256;
      if (!existing.deviceId && deviceId) existing.deviceId = deviceId;
      if (!existing.docSlug && docSlug) existing.docSlug = docSlug;
      if (!existing.eventTime && eventTime) existing.eventTime = eventTime;
    }
  }

  return Array.from(dedupMap.values());
}

async function upsertFindingsBatch(
  env: Env,
  sessionId: string,
  findings: NormalizedFinding[],
  nowIso: string
): Promise<void> {
  if (findings.length === 0) return;

  const upsertSql = `
    INSERT INTO findings (
      id, session_id, section, severity, title, detail, doc_slug, sha256, device_id, event_time, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(session_id, title, detail) DO UPDATE SET
      severity = CASE
        WHEN excluded.severity = 'detection' OR findings.severity = 'detection' THEN 'detection'
        WHEN excluded.severity = 'warning' OR findings.severity = 'warning' THEN 'warning'
        ELSE 'info'
      END,
      section = excluded.section,
      doc_slug = CASE WHEN excluded.doc_slug != '' THEN excluded.doc_slug ELSE findings.doc_slug END,
      sha256 = CASE WHEN excluded.sha256 != '' THEN excluded.sha256 ELSE findings.sha256 END,
      device_id = CASE WHEN excluded.device_id != '' THEN excluded.device_id ELSE findings.device_id END,
      event_time = CASE WHEN excluded.event_time != '' THEN excluded.event_time ELSE findings.event_time END
  `;

  for (let i = 0; i < findings.length; i += 50) {
    const chunk = findings.slice(i, i + 50);
    await env.DB.batch(
      chunk.map((f) =>
        env.DB.prepare(upsertSql).bind(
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
}

function escapeLike(raw: string): string {
  return raw.replace(/[\\%_]/g, (ch) => `\\${ch}`);
}

function safeParseJson<T>(raw: unknown, fallback: T): T {
  if (typeof raw !== 'string' || !raw.trim()) return fallback;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

function formatForensicReportTxt(
  session: Record<string, unknown>,
  scan: Record<string, unknown> | null,
  findings: ExportFindingRow[],
  rawMeta: { services?: Array<Record<string, unknown>>; warnings?: string[]; meta?: Record<string, unknown> }
): string {
  const lines: string[] = [];
  const sep = '='.repeat(76);
  const sub = '-'.repeat(76);

  lines.push(sep);
  lines.push(`SCRIPTY CHECKER FORENSIC REPORT  |  API v${API_VERSION}`);
  lines.push(sep);
  lines.push(`Session ID   : ${String(session.id || '')}`);
  lines.push(`Verdict      : ${String(scan?.verdict || (session.status === 'completed' ? 'CLEAN' : 'IN_PROGRESS'))}`);
  lines.push(`Game / Mode  : ${String(scan?.game || session.game || '')} (${String(scan?.scan_mode || session.scanMode || '')})`);
  if (session.playerTag) lines.push(`Player Tag   : ${String(session.playerTag)}`);
  lines.push(`Status       : ${String(session.status || '')} (${String(session.progressPercent ?? 0)}%)`);
  lines.push(`Created UTC  : ${String(session.createdAt || '')}`);
  if (scan?.completed_at || session.completedAt) {
    lines.push(`Completed UTC: ${String(scan?.completed_at || session.completedAt || '')}`);
  }
  if (scan?.duration_ms !== undefined && scan?.duration_ms !== null) {
    lines.push(`Duration     : ${(Number(scan.duration_ms) / 1000).toFixed(2)}s`);
  }
  lines.push(`Exported UTC : ${new Date().toISOString()}`);

  if (scan) {
    lines.push('');
    lines.push(sub);
    lines.push('SYSTEM INFORMATION');
    lines.push(sub);
    lines.push(`Machine / User : ${String(scan.machine_name || 'N/A')} \\ ${String(scan.user_name || 'N/A')}`);
    lines.push(`Elevated Admin : ${scan.is_admin ? 'Yes' : 'No'}`);
    lines.push(`Windows        : ${String(scan.windows_version || 'N/A')} (Build ${String(scan.windows_build || 'N/A')})`);
    lines.push(`OS Installed   : ${String(scan.windows_installed || 'N/A')}`);
    lines.push(`PC Boot Time   : ${String(scan.pc_start_time || 'N/A')}`);
    lines.push(`User Logon     : ${String(scan.user_logon_time || 'N/A')}`);
    lines.push(`Serial Number  : ${String(scan.serial_number || 'N/A')}`);
    lines.push(`Proxy / VPN    : ${String(scan.proxy_vpn || 'Not found')}`);
    lines.push(
      `Security Flags : SecureBoot=${scan.secure_boot ? 'ON' : 'OFF'} | CoreIsolation=${scan.core_isolation ? 'ON' : 'OFF'} | TestSigning=${scan.test_signing ? 'ON' : 'OFF'} | KernelDebug=${scan.kernel_debug ? 'ON' : 'OFF'}`
    );
    lines.push(
      `Counts         : Detections=${Number(scan.detections_count || 0)} | Warnings=${Number(scan.warnings_count || 0)} | Info=${Number(scan.info_count || 0)} | Total=${Number(scan.total_count || findings.length)}`
    );
    if (scan.notes && String(scan.notes).trim()) {
      lines.push('');
      lines.push(sub);
      lines.push('STAFF NOTES');
      lines.push(sub);
      lines.push(String(scan.notes).trim());
    }
  }

  lines.push('');
  lines.push(sub);
  lines.push(`FINDINGS (${findings.length})`);
  lines.push(sub);

  if (findings.length === 0) {
    lines.push('No findings recorded.');
  } else {
    for (let i = 0; i < findings.length; i++) {
      const f = findings[i];
      lines.push(
        `${i + 1}. [${f.severity.toUpperCase()}] [${f.section.toUpperCase()}] ${f.title}${f.eventTime ? ` (${f.eventTime})` : ''}`
      );
      if (f.detail) lines.push(`   Detail   : ${f.detail}`);
      if (f.sha256) {
        lines.push(`   SHA-256  : ${f.sha256}`);
        lines.push(`   VT Link  : https://www.virustotal.com/gui/file/${f.sha256}`);
      }
      if (f.deviceId) lines.push(`   DeviceID : ${f.deviceId}`);
      if (f.docSlug) lines.push(`   Doc Slug : ${f.docSlug}`);
    }
  }

  if (Array.isArray(rawMeta.services) && rawMeta.services.length > 0) {
    lines.push('');
    lines.push(sub);
    lines.push(`SERVICES (${rawMeta.services.length})`);
    lines.push(sub);
    for (const svc of rawMeta.services) {
      const flag = svc.isSuspicious ? ' [SUSPICIOUS]' : '';
      lines.push(
        `- ${String(svc.name || 'unknown')}: ${String(svc.status || 'unknown')} (Start=${String(svc.startType || 'N/A')}, PID=${String(svc.processId ?? 0)})${flag}${svc.note ? ` — ${String(svc.note)}` : ''}`
      );
    }
  }

  if (Array.isArray(rawMeta.warnings) && rawMeta.warnings.length > 0) {
    lines.push('');
    lines.push(sub);
    lines.push(`SCANNER WARNINGS (${rawMeta.warnings.length})`);
    lines.push(sub);
    for (const w of rawMeta.warnings) {
      lines.push(`- ${String(w)}`);
    }
  }

  lines.push('');
  lines.push(sep);
  return lines.join('\r\n');
}

export default {
  async fetch(request: Request, env: Env, _ctx: ExecutionContext): Promise<Response> {
    if (request.method === 'OPTIONS') {
      return new Response(null, {
        status: 204,
        headers: {
          ...securityHeaders(),
          ...corsHeaders(env, request),
        },
      });
    }

    const url = new URL(request.url);
    const path = url.pathname.replace(/\/+$/, '') || '/';
    const method = request.method.toUpperCase();

    try {
      // ── Health & Auth Verify ────────────────────────────────────────────────
      if (path === '/api/health' && method === 'GET') {
        return jsonResponse(
          { ok: true, service: 'scripty-checker-api', version: API_VERSION, timestamp: new Date().toISOString() },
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
          env.DB.prepare(
            `SELECT COUNT(*) AS count FROM sessions WHERE status IN ('waiting','active','scanning') AND expires_at > ?`
          )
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
          env.DB.prepare(
            `SELECT COUNT(*) AS c FROM sessions WHERE status IN ('waiting','active','scanning') AND expires_at > ?`
          )
            .bind(new Date().toISOString())
            .first<{ c: number }>(),
          env.DB.prepare(
            `SELECT id, actor, action, target, detail, created_at AS createdAt FROM audit_logs ORDER BY created_at DESC LIMIT 80`
          ).all(),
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
        return jsonResponse({ ok: true, sessionId: sid }, 200, env, request);
      }

      // ── Sessions: Create, List, Revoke/Delete ───────────────────────────────
      if (path === '/api/sessions' && method === 'POST') {
        if (!(await isAdmin(request, env))) return jsonResponse({ error: 'Invalid Admin Token.' }, 401, env, request);

        const parsed = await readJsonBody<CreateSessionRequest>(request, 128 * 1024);
        const body = parsed.ok ? parsed.data : {};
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
          .bind(
            sessionId,
            pinHash,
            pin,
            uploadTokenHash,
            game,
            scanMode,
            playerTag,
            now.toISOString(),
            expiresAt.toISOString()
          )
          .run();

        await writeAudit(env, 'create_pin', sessionId, `${game} (${scanMode}) ${playerTag}`.trim());

        return jsonResponse(
          {
            sessionId,
            pin,
            game,
            scanMode,
            playerTag,
            status: 'waiting',
            createdAt: now.toISOString(),
            expiresAt: expiresAt.toISOString(),
          },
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
                  COALESCE(NULLIF(stage_label, ''), progress_status) AS stageLabel,
                  created_at AS createdAt, expires_at AS expiresAt, completed_at AS completedAt
           FROM sessions ORDER BY created_at DESC LIMIT 50`
        ).all();
        return jsonResponse({ sessions: results || [] }, 200, env, request);
      }

      const sessionDeleteMatch = path.match(/^\/api\/sessions\/([a-f0-9]{8,32})$/i);
      if (sessionDeleteMatch && method === 'DELETE') {
        if (!(await isAdmin(request, env))) return jsonResponse({ error: 'Invalid Admin Token.' }, 401, env, request);
        const sessionId = sessionDeleteMatch[1];
        const existing = await env.DB.prepare(`SELECT id, status, game, player_tag FROM sessions WHERE id = ?`)
          .bind(sessionId)
          .first<{ id: string; status: string; game: string; player_tag: string }>();

        if (!existing) {
          return jsonResponse({ error: 'Session not found.' }, 404, env, request);
        }

        await env.DB.prepare(`DELETE FROM sessions WHERE id = ?`).bind(sessionId).run();
        await writeAudit(
          env,
          'revoke_session',
          sessionId,
          `Revoked ${existing.status} session (${existing.game}${existing.player_tag ? ` / ${existing.player_tag}` : ''})`
        );
        return jsonResponse({ ok: true, sessionId }, 200, env, request);
      }

      // ── Verify PIN (Scanner Client) with D1 Rate Limiting ───────────────────
      if (path === '/api/pins/verify' && method === 'POST') {
        const nowMs = Date.now();
        const clientIp = getClientIp(request);
        const rateKey = await hashRateLimitKey('pin_verify', clientIp);

        const rateStatus = await checkPinRateLimit(env, rateKey, nowMs);
        if (rateStatus.blocked) {
          return jsonResponse(
            {
              error: 'Too many failed PIN attempts. Please try again later.',
              retryAfterSeconds: rateStatus.retryAfterSeconds,
            },
            429,
            env,
            request,
            { 'Retry-After': String(rateStatus.retryAfterSeconds) }
          );
        }

        const parsed = await readJsonBody<VerifyPinRequest>(request, 64 * 1024);
        if (!parsed.ok) {
          await recordPinFailure(env, rateKey, nowMs);
          return jsonResponse({ error: parsed.error }, parsed.status, env, request);
        }

        const pin = (parsed.data?.pin || '').replace(/\D/g, '');
        if (pin.length < 4 || pin.length > 8) {
          await recordPinFailure(env, rateKey, nowMs);
          return jsonResponse({ error: 'Invalid PIN format.' }, 400, env, request);
        }

        const pinHash = await sha256Hex(pin);
        const session = await env.DB.prepare(
          `SELECT id, game, scan_mode, status, expires_at FROM sessions WHERE pin_hash = ?`
        )
          .bind(pinHash)
          .first<{ id: string; game: string; scan_mode: string; status: string; expires_at: string }>();

        if (!session) {
          await recordPinFailure(env, rateKey, nowMs);
          return jsonResponse({ error: 'PIN not found or invalid.' }, 404, env, request);
        }
        if (session.status === 'completed') {
          await recordPinFailure(env, rateKey, nowMs);
          return jsonResponse({ error: 'This PIN was already used.' }, 409, env, request);
        }
        if (new Date(session.expires_at).getTime() < nowMs) {
          await env.DB.prepare(`UPDATE sessions SET status = 'expired' WHERE id = ?`).bind(session.id).run();
          await recordPinFailure(env, rateKey, nowMs);
          return jsonResponse({ error: 'This PIN has expired. Request a new PIN.' }, 410, env, request);
        }

        await clearPinRateLimit(env, rateKey);

        const uploadToken = generateToken(32);
        const uploadTokenHash = await sha256Hex(uploadToken);
        const nowIso = new Date(nowMs).toISOString();

        await env.DB.prepare(
          `UPDATE sessions
           SET status = 'active', upload_token_hash = ?, activated_at = ?,
               progress_percent = 5,
               progress_status = 'PIN verified — initializing forensic scanner',
               stage_label = 'PIN verified — initializing forensic scanner'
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

      // ── Cancel Live Scan (Staff Stop Scan) ──────────────────────────────────
      const cancelMatch = path.match(/^\/api\/scans\/([a-f0-9]{8,32})\/cancel$/i);
      if (cancelMatch && method === 'POST') {
        if (!(await isAdmin(request, env))) return jsonResponse({ error: 'Invalid Admin Token.' }, 401, env, request);
        const sessionId = cancelMatch[1];

        const existing = await env.DB.prepare(`SELECT id, status, game, player_tag FROM sessions WHERE id = ?`)
          .bind(sessionId)
          .first<{ id: string; status: string; game: string; player_tag: string }>();

        if (!existing) {
          return jsonResponse({ error: 'Scan session not found.' }, 404, env, request);
        }
        if (existing.status === 'completed') {
          return jsonResponse({ error: 'Scan is already completed.' }, 409, env, request);
        }

        const nowIso = new Date().toISOString();
        await env.DB.prepare(
          `UPDATE sessions
           SET status = 'cancelled',
               progress_status = 'Cancelled by staff',
               stage_label = 'Cancelled by staff',
               completed_at = COALESCE(completed_at, ?)
           WHERE id = ?`
        )
          .bind(nowIso, sessionId)
          .run();

        await writeAudit(
          env,
          'cancel_scan',
          sessionId,
          `Cancelled by staff (${existing.game}${existing.player_tag ? ` / ${existing.player_tag}` : ''})`
        );

        return jsonResponse({ ok: true, sessionId, status: 'cancelled' }, 200, env, request);
      }

      // ── Live Progress Stream (Deduplicated + Gzip-Capable + Cancel Check) ───
      const progressMatch = path.match(/^\/api\/scans\/([a-f0-9]{8,32})\/progress$/i);
      if (progressMatch && method === 'POST') {
        const sessionId = progressMatch[1];
        const auth = await requireUploadToken(request, env, sessionId);
        if (!auth.ok || !auth.session) return jsonResponse({ error: 'Invalid upload token.' }, 401, env, request);

        if (auth.session.status === 'cancelled') {
          const currentPercent = Math.max(0, Math.min(100, Number(auth.session.progress_percent ?? 0)));
          const currentStatus = String(auth.session.progress_status || 'Cancelled by staff');
          const currentStage = String(auth.session.stage_label || currentStatus);
          return jsonResponse(
            {
              ok: true,
              sessionId,
              percent: currentPercent,
              status: currentStatus,
              stage: currentStage,
              ingested: 0,
              cancelled: true,
            },
            200,
            env,
            request
          );
        }

        const parsed = await readJsonBody<ProgressUpdateRequest>(request, 4 * 1024 * 1024);
        if (!parsed.ok) return jsonResponse({ error: parsed.error }, parsed.status, env, request);
        const body = parsed.data;

        const percent = Math.max(0, Math.min(99, Math.round(Number(body.percent) || 0)));
        const stageLabel = String(body.stage || body.status || 'Scanning...').trim().slice(0, 180) || 'Scanning...';
        const statusText = String(body.status || body.stage || 'Scanning...').trim().slice(0, 180) || 'Scanning...';
        const nowIso = new Date().toISOString();

        await env.DB.prepare(
          `UPDATE sessions
           SET status = 'scanning', progress_percent = ?, progress_status = ?, stage_label = ?
           WHERE id = ? AND status != 'cancelled'`
        )
          .bind(percent, statusText, stageLabel, sessionId)
          .run();

        const postUpdate = await env.DB.prepare(`SELECT status FROM sessions WHERE id = ?`)
          .bind(sessionId)
          .first<{ status: string }>();
        const isCancelled = postUpdate?.status === 'cancelled';

        let ingested = 0;
        if (!isCancelled && body.baseline && typeof body.baseline === 'object') {
          const b = body.baseline;
          const game = String(auth.session.game || 'FiveM');
          const scanMode = String(auth.session.scan_mode || 'deep');
          await env.DB.prepare(
            `INSERT INTO scans (
              session_id, game, scan_mode, verdict,
              detections_count, warnings_count, info_count, total_count,
              started_at, completed_at, duration_ms, is_admin,
              windows_version, windows_build, windows_installed,
              pc_start_time, user_logon_time, serial_number, proxy_vpn,
              machine_name, user_name, test_signing, kernel_debug,
              secure_boot, core_isolation, raw_meta_json
            ) VALUES (?, ?, ?, 'IN_PROGRESS', 0, 0, 0, 0, ?, '', 0, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 0, 1, 1, ?)
            ON CONFLICT(session_id) DO UPDATE SET
              is_admin = excluded.is_admin,
              windows_version = CASE WHEN excluded.windows_version != '' THEN excluded.windows_version ELSE scans.windows_version END,
              windows_build = CASE WHEN excluded.windows_build != '' THEN excluded.windows_build ELSE scans.windows_build END,
              windows_installed = CASE WHEN excluded.windows_installed != '' THEN excluded.windows_installed ELSE scans.windows_installed END,
              pc_start_time = CASE WHEN excluded.pc_start_time != '' THEN excluded.pc_start_time ELSE scans.pc_start_time END,
              user_logon_time = CASE WHEN excluded.user_logon_time != '' THEN excluded.user_logon_time ELSE scans.user_logon_time END,
              serial_number = CASE WHEN excluded.serial_number != '' THEN excluded.serial_number ELSE scans.serial_number END,
              proxy_vpn = CASE WHEN excluded.proxy_vpn != '' THEN excluded.proxy_vpn ELSE scans.proxy_vpn END,
              machine_name = CASE WHEN excluded.machine_name != '' THEN excluded.machine_name ELSE scans.machine_name END,
              user_name = CASE WHEN excluded.user_name != '' THEN excluded.user_name ELSE scans.user_name END,
              raw_meta_json = CASE WHEN scans.raw_meta_json = '' OR scans.raw_meta_json IS NULL THEN excluded.raw_meta_json ELSE scans.raw_meta_json END`
          )
            .bind(
              sessionId,
              game,
              scanMode,
              nowIso,
              b.isAdmin ? 1 : 0,
              (b.windowsVersion || '').slice(0, 128),
              (b.windowsBuild || '').slice(0, 64),
              (b.windowsInstalled || '').slice(0, 64),
              (b.pcStartTime || '').slice(0, 64),
              (b.userLogonTime || '').slice(0, 64),
              (b.serialNumber || '').slice(0, 128),
              (b.proxyVpn || 'Not found').slice(0, 128),
              (b.machineName || '').slice(0, 128),
              (b.userName || '').slice(0, 128),
              JSON.stringify({ services: [], warnings: [], meta: { explorerStartTime: (b.explorerStartTime || '').slice(0, 64) } })
            )
            .run();
        }

        if (!isCancelled && Array.isArray(body.findings) && body.findings.length > 0) {
          const normalized = normalizeAndDedupeFindings(body.findings, 250);
          await upsertFindingsBatch(env, sessionId, normalized, nowIso);
          ingested = normalized.length;
        }

        return jsonResponse(
          {
            ok: true,
            sessionId,
            percent,
            status: isCancelled ? 'Cancelled by staff' : statusText,
            stage: isCancelled ? 'Cancelled by staff' : stageLabel,
            ingested,
            cancelled: isCancelled,
          },
          200,
          env,
          request
        );
      }

      // ── Complete Scan Upload (Deduplicated + Gzip-Capable) ──────────────────
      const completeMatch = path.match(/^\/api\/scans\/([a-f0-9]{8,32})\/complete$/i);
      if (completeMatch && method === 'POST') {
        const sessionId = completeMatch[1];
        const auth = await requireUploadToken(request, env, sessionId);
        if (!auth.ok || !auth.session) return jsonResponse({ error: 'Invalid upload token.' }, 401, env, request);
        if (auth.session.status === 'cancelled') {
          return jsonResponse({ ok: false, cancelled: true, error: 'Scan was cancelled by staff.' }, 409, env, request);
        }

        const parsed = await readJsonBody<CompleteScanRequest>(request, 10 * 1024 * 1024);
        if (!parsed.ok) return jsonResponse({ error: parsed.error }, parsed.status, env, request);
        const body = parsed.data;

        const nowIso = new Date().toISOString();
        const game = body.game || String(auth.session.game || 'FiveM');
        const scanMode = body.scanMode || String(auth.session.scan_mode || 'deep');

        if (Array.isArray(body.findings) && body.findings.length > 0) {
          const normalizedFindings = normalizeAndDedupeFindings(body.findings, 2500);
          await upsertFindingsBatch(env, sessionId, normalizedFindings, nowIso);
        }

        const counts = await env.DB.prepare(
          `SELECT
             COALESCE(SUM(CASE WHEN severity = 'detection' THEN 1 ELSE 0 END), 0) AS detections,
             COALESCE(SUM(CASE WHEN severity = 'warning' THEN 1 ELSE 0 END), 0) AS warnings,
             COALESCE(SUM(CASE WHEN severity = 'info' THEN 1 ELSE 0 END), 0) AS info,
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
            `INSERT INTO scans (
              session_id, game, scan_mode, verdict,
              detections_count, warnings_count, info_count, total_count,
              started_at, completed_at, duration_ms, is_admin,
              windows_version, windows_build, windows_installed,
              pc_start_time, user_logon_time, serial_number, proxy_vpn,
              machine_name, user_name, test_signing, kernel_debug,
              secure_boot, core_isolation, raw_meta_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(session_id) DO UPDATE SET
              game = excluded.game,
              scan_mode = excluded.scan_mode,
              verdict = excluded.verdict,
              detections_count = excluded.detections_count,
              warnings_count = excluded.warnings_count,
              info_count = excluded.info_count,
              total_count = excluded.total_count,
              started_at = excluded.started_at,
              completed_at = excluded.completed_at,
              duration_ms = excluded.duration_ms,
              is_admin = excluded.is_admin,
              windows_version = excluded.windows_version,
              windows_build = excluded.windows_build,
              windows_installed = excluded.windows_installed,
              pc_start_time = excluded.pc_start_time,
              user_logon_time = excluded.user_logon_time,
              serial_number = excluded.serial_number,
              proxy_vpn = excluded.proxy_vpn,
              machine_name = excluded.machine_name,
              user_name = excluded.user_name,
              test_signing = excluded.test_signing,
              kernel_debug = excluded.kernel_debug,
              secure_boot = excluded.secure_boot,
              core_isolation = excluded.core_isolation,
              raw_meta_json = excluded.raw_meta_json`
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
            JSON.stringify({ services: body.services || [], warnings: body.warnings || [], meta: body.meta || {} }).slice(
              0,
              128000
            )
          ),
          env.DB.prepare(
            `UPDATE sessions
             SET status = 'completed', progress_percent = 100,
                 progress_status = 'Scan complete', stage_label = 'Scan complete', completed_at = ?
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

      // ── Export Forensic Report (JSON or TXT) ────────────────────────────────
      const scanExportMatch = path.match(/^\/api\/scans\/([a-f0-9]{8,32})\/export$/i);
      if (scanExportMatch && method === 'GET') {
        const sessionId = scanExportMatch[1];
        const rawFormat = (url.searchParams.get('format') || 'json').toLowerCase();
        const format = rawFormat === 'txt' ? 'txt' : 'json';

        const [session, scan, findingsRes] = await Promise.all([
          env.DB.prepare(
            `SELECT id, game, scan_mode AS scanMode, player_tag AS playerTag, status,
                    progress_percent AS progressPercent, progress_status AS progressStatus,
                    COALESCE(NULLIF(stage_label, ''), progress_status) AS stageLabel,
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
            .all<ExportFindingRow>(),
        ]);

        if (!session) return jsonResponse({ error: 'Scan session not found.' }, 404, env, request);

        const findings = findingsRes.results || [];
        const rawMeta = safeParseJson<{
          services?: Array<Record<string, unknown>>;
          warnings?: string[];
          meta?: Record<string, unknown>;
        }>(scan?.raw_meta_json, {});

        if (format === 'txt') {
          const textBody = formatForensicReportTxt(session, scan || null, findings, rawMeta);
          return new Response(textBody, {
            status: 200,
            headers: {
              'Content-Type': 'text/plain; charset=utf-8',
              'Content-Disposition': `attachment; filename="scripty-checker-scan-${sessionId}.txt"`,
              'Cache-Control': 'no-store',
              ...securityHeaders(),
              ...corsHeaders(env, request),
            },
          });
        }

        const exportPayload = {
          exportedAt: new Date().toISOString(),
          apiVersion: API_VERSION,
          session,
          scan: scan
            ? {
                ...scan,
                meta: rawMeta,
              }
            : null,
          findings,
        };

        return new Response(JSON.stringify(exportPayload, null, 2), {
          status: 200,
          headers: {
            'Content-Type': 'application/json; charset=utf-8',
            'Content-Disposition': `attachment; filename="scripty-checker-scan-${sessionId}.json"`,
            'Cache-Control': 'no-store',
            ...securityHeaders(),
            ...corsHeaders(env, request),
          },
        });
      }

      // ── Get Scan Report ─────────────────────────────────────────────────────
      const scanGetMatch = path.match(/^\/api\/scans\/([a-f0-9]{8,32})$/i);
      if (scanGetMatch && method === 'GET') {
        const sessionId = scanGetMatch[1];
        const [session, scan, findingsRes] = await Promise.all([
          env.DB.prepare(
            `SELECT id, game, scan_mode AS scanMode, player_tag AS playerTag, status,
                    progress_percent AS progressPercent, progress_status AS progressStatus,
                    COALESCE(NULLIF(stage_label, ''), progress_status) AS stageLabel,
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
        const parsedScan = scan
          ? {
              ...scan,
              meta: safeParseJson<{ services?: unknown[]; warnings?: string[]; meta?: Record<string, unknown> }>(
                scan.raw_meta_json,
                {}
              ),
            }
          : null;
        return jsonResponse({ session, scan: parsedScan, findings: findingsRes.results || [] }, 200, env, request);
      }

      // ── Notes & Searchable/Paginated Scan List ──────────────────────────────
      const notesMatch = path.match(/^\/api\/scans\/([a-f0-9]{8,32})\/notes$/i);
      if (notesMatch && method === 'PATCH') {
        if (!(await isAdmin(request, env))) return jsonResponse({ error: 'Unauthorized' }, 401, env, request);
        const parsed = await readJsonBody<{ notes?: string }>(request, 64 * 1024);
        if (!parsed.ok) return jsonResponse({ error: parsed.error }, parsed.status, env, request);
        const notes = String(parsed.data?.notes || '').slice(0, 4000);
        const res = await env.DB.prepare(`UPDATE scans SET notes = ? WHERE session_id = ?`)
          .bind(notes, notesMatch[1])
          .run();
        if (!res.meta.changes) {
          return jsonResponse({ error: 'Scan report not found.' }, 404, env, request);
        }
        await writeAudit(env, 'update_notes', notesMatch[1], `${notes.length} chars`);
        return jsonResponse({ ok: true, sessionId: notesMatch[1], notes }, 200, env, request);
      }

      if (path === '/api/scans' && method === 'GET') {
        if (!(await isAdmin(request, env))) return jsonResponse({ error: 'Unauthorized' }, 401, env, request);

        const q = (url.searchParams.get('q') || '').trim().slice(0, 120);
        const gameFilter = (url.searchParams.get('game') || '').trim();
        const verdictFilter = (url.searchParams.get('verdict') || '').trim().toUpperCase();
        const limit = Math.max(1, Math.min(100, Math.floor(Number(url.searchParams.get('limit') || 60)) || 60));

        const rawPage = Number(url.searchParams.get('page') || 0);
        const rawOffset = Number(url.searchParams.get('offset') || 0);
        const offset =
          rawPage >= 1
            ? (Math.floor(rawPage) - 1) * limit
            : Math.max(0, Math.floor(Number.isFinite(rawOffset) ? rawOffset : 0));

        const whereClauses: string[] = ['1 = 1'];
        const binds: unknown[] = [];

        if (gameFilter && gameFilter !== 'All') {
          whereClauses.push(`s.game = ?`);
          binds.push(gameFilter);
        }
        if (verdictFilter && verdictFilter !== 'ALL') {
          whereClauses.push(`s.verdict = ?`);
          binds.push(verdictFilter);
        }
        if (q) {
          const pattern = `%${escapeLike(q.toLowerCase())}%`;
          whereClauses.push(`(
            LOWER(s.session_id) LIKE ? ESCAPE '\\'
            OR LOWER(COALESCE(sess.player_tag, '')) LIKE ? ESCAPE '\\'
            OR LOWER(COALESCE(s.machine_name, '')) LIKE ? ESCAPE '\\'
            OR LOWER(COALESCE(s.user_name, '')) LIKE ? ESCAPE '\\'
            OR EXISTS (
              SELECT 1 FROM findings f
              WHERE f.session_id = s.session_id
                AND (LOWER(f.title) LIKE ? ESCAPE '\\' OR LOWER(f.detail) LIKE ? ESCAPE '\\')
            )
          )`);
          binds.push(pattern, pattern, pattern, pattern, pattern, pattern);
        }

        const whereSql = whereClauses.join(' AND ');

        const listSql = `
          SELECT s.session_id AS sessionId, s.game, s.scan_mode AS scanMode, s.verdict,
                 s.detections_count AS detectionsCount, s.warnings_count AS warningsCount,
                 s.info_count AS infoCount, s.total_count AS totalCount,
                 s.completed_at AS completedAt, s.machine_name AS machineName,
                 s.user_name AS userName, sess.player_tag AS playerTag
          FROM scans s
          LEFT JOIN sessions sess ON sess.id = s.session_id
          WHERE ${whereSql}
          ORDER BY s.completed_at DESC
          LIMIT ? OFFSET ?
        `;

        const countSql = `
          SELECT COUNT(*) AS total
          FROM scans s
          LEFT JOIN sessions sess ON sess.id = s.session_id
          WHERE ${whereSql}
        `;

        const [listRes, countRow] = await Promise.all([
          env.DB.prepare(listSql).bind(...binds, limit, offset).all(),
          env.DB.prepare(countSql).bind(...binds).first<{ total: number }>(),
        ]);

        const scans = listRes.results || [];
        const total = countRow?.total ?? 0;

        return jsonResponse(
          {
            scans,
            total,
            limit,
            offset,
            hasMore: offset + scans.length < total,
          },
          200,
          env,
          request
        );
      }

      // ── Custom Rules CRUD + Patch + Bulk Import ─────────────────────────────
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
        const parsed = await readJsonBody<CustomRuleInput>(request, 128 * 1024);
        if (!parsed.ok) return jsonResponse({ error: parsed.error }, parsed.status, env, request);
        const body = parsed.data;

        if (!body || !body.name?.trim() || !body.pattern?.trim()) {
          return jsonResponse({ error: 'Rule name and pattern are required.' }, 400, env, request);
        }
        const ruleType: RuleType = VALID_RULE_TYPES.has(body.ruleType) ? body.ruleType : 'string';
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
        await writeAudit(env, 'add_rule', id, `${ruleType}: ${body.name}`);
        return jsonResponse({ ok: true, id }, 201, env, request);
      }

      if (path === '/api/rules/bulk' && method === 'POST') {
        if (!(await isAdmin(request, env))) return jsonResponse({ error: 'Unauthorized' }, 401, env, request);
        const parsed = await readJsonBody<{
          ruleType?: RuleType;
          targetProcess?: string;
          game?: string;
          severity?: 'detection' | 'warning';
          lines?: string;
        }>(request, 1024 * 1024);
        if (!parsed.ok) return jsonResponse({ error: parsed.error }, parsed.status, env, request);
        const body = parsed.data;

        const rawLines = (body?.lines || '')
          .split(/\r?\n/)
          .map((l) => l.trim())
          .filter(Boolean);
        const ruleType: RuleType = body?.ruleType && VALID_RULE_TYPES.has(body.ruleType) ? body.ruleType : 'string';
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
              ).bind(
                generateToken(8),
                ruleType,
                e.name.slice(0, 120),
                target,
                game,
                e.pattern.slice(0, 2000),
                severity,
                nowIso
              )
            )
          );
        }
        await writeAudit(env, 'bulk_import_rules', target, `Imported ${entries.length} rules`);
        return jsonResponse({ ok: true, imported: entries.length }, 201, env, request);
      }

      const ruleMatch = path.match(/^\/api\/rules\/([a-f0-9]{8,32})$/i);
      if (ruleMatch && method === 'PATCH') {
        if (!(await isAdmin(request, env))) return jsonResponse({ error: 'Unauthorized' }, 401, env, request);
        const ruleId = ruleMatch[1];

        const parsed = await readJsonBody<UpdateRuleInput>(request, 128 * 1024);
        if (!parsed.ok) return jsonResponse({ error: parsed.error }, parsed.status, env, request);
        const body = parsed.data;

        const existing = await env.DB.prepare(`SELECT id FROM custom_rules WHERE id = ?`)
          .bind(ruleId)
          .first<{ id: string }>();
        if (!existing) return jsonResponse({ error: 'Rule not found.' }, 404, env, request);

        const sets: string[] = [];
        const binds: unknown[] = [];
        const changedFields: string[] = [];

        if (body.enabled !== undefined) {
          const enabledVal = body.enabled === true || body.enabled === 1 ? 1 : 0;
          sets.push('enabled = ?');
          binds.push(enabledVal);
          changedFields.push(`enabled=${enabledVal}`);
        }
        if (typeof body.name === 'string' && body.name.trim()) {
          sets.push('name = ?');
          binds.push(body.name.trim().slice(0, 120));
          changedFields.push('name');
        }
        if (typeof body.pattern === 'string' && body.pattern.trim()) {
          sets.push('pattern = ?');
          binds.push(body.pattern.trim().slice(0, 4000));
          changedFields.push('pattern');
        }
        if (body.severity === 'detection' || body.severity === 'warning') {
          sets.push('severity = ?');
          binds.push(body.severity);
          changedFields.push(`severity=${body.severity}`);
        }
        if (body.ruleType && VALID_RULE_TYPES.has(body.ruleType)) {
          sets.push('rule_type = ?');
          binds.push(body.ruleType);
          changedFields.push(`ruleType=${body.ruleType}`);
        }
        if (typeof body.targetProcess === 'string' && body.targetProcess.trim()) {
          sets.push('target_process = ?');
          binds.push(body.targetProcess.trim().slice(0, 64));
          changedFields.push('targetProcess');
        }
        if (typeof body.game === 'string' && body.game.trim()) {
          sets.push('game = ?');
          binds.push(body.game.trim().slice(0, 64));
          changedFields.push('game');
        }

        if (sets.length === 0) {
          return jsonResponse({ error: 'No valid updatable fields provided.' }, 400, env, request);
        }

        binds.push(ruleId);
        await env.DB.prepare(`UPDATE custom_rules SET ${sets.join(', ')} WHERE id = ?`).bind(...binds).run();

        const updated = await env.DB.prepare(
          `SELECT id, rule_type AS ruleType, name, target_process AS targetProcess,
                  game, pattern, severity, enabled, created_at AS createdAt
           FROM custom_rules WHERE id = ?`
        )
          .bind(ruleId)
          .first();

        await writeAudit(env, 'update_rule', ruleId, changedFields.join(', '));
        return jsonResponse({ ok: true, rule: updated }, 200, env, request);
      }

      if (ruleMatch && method === 'DELETE') {
        if (!(await isAdmin(request, env))) return jsonResponse({ error: 'Unauthorized' }, 401, env, request);
        await env.DB.prepare(`DELETE FROM custom_rules WHERE id = ?`).bind(ruleMatch[1]).run();
        await writeAudit(env, 'delete_rule', ruleMatch[1], '');
        return jsonResponse({ ok: true, id: ruleMatch[1] }, 200, env, request);
      }

      return jsonResponse({ error: 'Not found' }, 404, env, request);
    } catch (err) {
      console.error(JSON.stringify({ event: 'unhandled_error', path, method, message: String(err) }));
      return jsonResponse({ error: 'Internal server error' }, 500, env, request);
    }
  },
} satisfies ExportedHandler<Env>;
