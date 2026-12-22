// js/api.js — Scripty Checker Cloudflare Worker API Client v5.0.0 (Admin Token Auth)

window.SentinelApi = {
  async request(path, options = {}) {
    const base = window.getApiBase();
    if (!base) throw new Error('NO_BACKEND');
    const headers = {
      ...(options.body ? { 'Content-Type': 'application/json' } : {}),
      ...(options.headers || {}),
    };
    if (options.staffAuth) {
      const token = window.getStaffToken();
      if (token) headers.Authorization = `Bearer ${token}`;
    }
    const res = await fetch(`${base}${path}`, {
      method: options.method || 'GET',
      headers,
      body: options.body ? JSON.stringify(options.body) : undefined,
    });
    if (options.rawText) {
      const txt = await res.text();
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      return txt;
    }
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
    return data;
  },

  verifyAuth() {
    return this.request('/api/auth/verify', { staffAuth: true });
  },
  logout() {
    localStorage.removeItem('sentinel_staff_token');
  },
  getStats() {
    return this.request('/api/stats');
  },
  getScan(sessionId) {
    return this.request(`/api/scans/${encodeURIComponent(sessionId)}`);
  },
  cancelScan(sessionId) {
    return this.request(`/api/scans/${encodeURIComponent(sessionId)}/cancel`, {
      method: 'POST',
      staffAuth: true,
    });
  },
  exportScanUrl(sessionId, format = 'txt') {
    const base = window.getApiBase();
    return `${base}/api/scans/${encodeURIComponent(sessionId)}/export?format=${encodeURIComponent(format)}`;
  },
  exportScan(sessionId, format = 'txt') {
    return this.request(`/api/scans/${encodeURIComponent(sessionId)}/export?format=${encodeURIComponent(format)}`, {
      rawText: format === 'txt',
    });
  },
  createSession(payload) {
    return this.request('/api/sessions', { method: 'POST', body: payload, staffAuth: true });
  },
  listSessions() {
    return this.request('/api/sessions', { staffAuth: true });
  },
  deleteSession(sessionId) {
    return this.request(`/api/sessions/${encodeURIComponent(sessionId)}`, { method: 'DELETE', staffAuth: true });
  },
  listScans(params = {}) {
    const clean = {};
    for (const [k, v] of Object.entries(params)) {
      if (v !== undefined && v !== null && v !== '' && v !== 'All') {
        clean[k] = String(v);
      }
    }
    const qs = new URLSearchParams(clean).toString();
    return this.request(`/api/scans${qs ? '?' + qs : ''}`, { staffAuth: true });
  },
  updateScanNotes(sessionId, notes) {
    return this.request(`/api/scans/${encodeURIComponent(sessionId)}/notes`, {
      method: 'PATCH',
      body: { notes },
      staffAuth: true,
    });
  },
  listRules() {
    return this.request('/api/rules', { staffAuth: true });
  },
  createRule(payload) {
    return this.request('/api/rules', { method: 'POST', body: payload, staffAuth: true });
  },
  updateRule(ruleId, payload) {
    return this.request(`/api/rules/${encodeURIComponent(ruleId)}`, {
      method: 'PATCH',
      body: payload,
      staffAuth: true,
    });
  },
  bulkImportRules(payload) {
    return this.request('/api/rules/bulk', { method: 'POST', body: payload, staffAuth: true });
  },
  deleteRule(ruleId) {
    return this.request(`/api/rules/${encodeURIComponent(ruleId)}`, { method: 'DELETE', staffAuth: true });
  },
  getAdminOverview() {
    return this.request('/api/admin/overview', { staffAuth: true });
  },
  deleteScan(sessionId) {
    return this.request(`/api/admin/scans/${encodeURIComponent(sessionId)}`, { method: 'DELETE', staffAuth: true });
  },
};

window.SentinelUI = {
  esc(str) {
    return String(str ?? '').replace(/[&<>"']/g, (c) => ({
      '&': '&amp;',
      '<': '&lt;',
      '>': '&gt;',
      '"': '&quot;',
      "'": '&#39;',
    }[c]));
  },

  toast(message, isError = false) {
    let el = document.getElementById('sentinel-toast');
    if (!el) {
      el = document.createElement('div');
      el.id = 'sentinel-toast';
      el.className = 'sentinel-toast';
      document.body.appendChild(el);
    }
    el.className = `sentinel-toast${isError ? ' toast-danger' : ''}`;
    el.innerHTML = `<i class="fas ${isError ? 'fa-circle-exclamation text-danger' : 'fa-circle-check text-accent'}"></i> <span>${this.esc(message)}</span>`;
    requestAnimationFrame(() => el.classList.add('show'));
    clearTimeout(el._timer);
    el._timer = setTimeout(() => el.classList.remove('show'), 2400);
  },

  parseUtcMs(str) {
    if (!str || typeof str !== 'string') return null;
    const s = str.trim();
    if (!s || s === 'N/A' || s === '—' || s === 'In progress') return null;
    // ISO-8601 with explicit Z or timezone offset
    if (/(?:Z|[+-]\d{2}:?\d{2})$/i.test(s)) {
      const ms = Date.parse(s);
      return Number.isFinite(ms) ? ms : null;
    }
    // Space/T-separated UTC string from scanner/D1 (e.g. "2026-12-22 07:58:12")
    const m = s.match(/^(\d{4})-(\d{2})-(\d{2})[ T](\d{2}):(\d{2})(?::(\d{2}))?/);
    if (!m) return null;
    const ms = Date.UTC(Number(m[1]), Number(m[2]) - 1, Number(m[3]), Number(m[4]), Number(m[5]), Number(m[6] || 0));
    return Number.isFinite(ms) ? ms : null;
  },

  formatLocalTime(str, fallback = '—') {
    const ms = this.parseUtcMs(str);
    if (ms === null) return str ? String(str) : fallback;
    const d = new Date(ms);
    const p2 = (n) => String(n).padStart(2, '0');
    return `${d.getFullYear()}-${p2(d.getMonth() + 1)}-${p2(d.getDate())} ${p2(d.getHours())}:${p2(d.getMinutes())}:${p2(d.getSeconds())}`;
  },

  async copy(text, label = 'Copied to clipboard') {
    try {
      await navigator.clipboard.writeText(text);
      this.toast(label);
      return true;
    } catch {
      this.toast('Clipboard copy blocked by browser', true);
      return false;
    }
  },
};

document.addEventListener('DOMContentLoaded', () => {
  const hamburger = document.querySelector('.hamburger');
  const navLinks = document.querySelector('.nav-links');
  if (!hamburger || !navLinks) return;
  hamburger.addEventListener('click', () => {
    hamburger.classList.toggle('active');
    navLinks.classList.toggle('active');
  });
  navLinks.querySelectorAll('a').forEach((a) => {
    a.addEventListener('click', () => {
      hamburger.classList.remove('active');
      navLinks.classList.remove('active');
    });
  });
});
