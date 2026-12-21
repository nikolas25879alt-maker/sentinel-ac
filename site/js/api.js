// site/js/api.js — SentinelAC API Client + Discord OAuth2 Session Handler

// Capture #token=... or #auth_error=... returned from Discord OAuth2 callback
(function captureOAuthHash() {
  const hash = window.location.hash || '';
  if (!hash.startsWith('#')) return;
  const params = new URLSearchParams(hash.slice(1));
  const token = params.get('token');
  const authErr = params.get('auth_error');
  if (token) {
    localStorage.setItem('sentinel_staff_token', token);
    history.replaceState(null, '', window.location.pathname + window.location.search);
  }
  if (authErr) {
    sessionStorage.setItem('sentinel_auth_error', authErr);
    history.replaceState(null, '', window.location.pathname + window.location.search);
  }
})();

window.SentinelApi = {
  async request(path, options = {}) {
    const base = window.getApiBase();
    if (!base) throw new Error('NO_BACKEND');
    const headers = {
      'Content-Type': 'application/json',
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
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
    return data;
  },

  getDiscordLoginUrl(returnTo) {
    const base = window.getApiBase();
    const target = returnTo || window.location.href.split('#')[0];
    return `${base}/api/auth/discord/login?returnTo=${encodeURIComponent(target)}`;
  },

  getMe() {
    return this.request('/api/auth/me', { staffAuth: true });
  },

  async logout() {
    try { await this.request('/api/auth/logout', { method: 'POST', staffAuth: true }); } catch {}
    localStorage.removeItem('sentinel_staff_token');
  },

  getStats() { return this.request('/api/stats'); },
  getScan(sessionId) { return this.request(`/api/scans/${encodeURIComponent(sessionId)}`); },
  createSession(payload) { return this.request('/api/sessions', { method: 'POST', body: payload, staffAuth: true }); },
  listSessions() { return this.request('/api/sessions', { staffAuth: true }); },
  listScans(params = {}) {
    const qs = new URLSearchParams(params).toString();
    return this.request(`/api/scans${qs ? '?' + qs : ''}`, { staffAuth: true });
  },
  updateScanNotes(sessionId, notes) {
    return this.request(`/api/scans/${encodeURIComponent(sessionId)}/notes`, { method: 'PATCH', body: { notes }, staffAuth: true });
  },
  listRules() { return this.request('/api/rules', { staffAuth: true }); },
  createRule(payload) { return this.request('/api/rules', { method: 'POST', body: payload, staffAuth: true }); },
  bulkImportRules(payload) { return this.request('/api/rules/bulk', { method: 'POST', body: payload, staffAuth: true }); },
  deleteRule(ruleId) { return this.request(`/api/rules/${encodeURIComponent(ruleId)}`, { method: 'DELETE', staffAuth: true }); },

  // Admin Panel endpoints
  getAdminOverview() { return this.request('/api/admin/overview', { staffAuth: true }); },
  listUsers() { return this.request('/api/admin/users', { staffAuth: true }); },
  updateUser(userId, payload) { return this.request(`/api/admin/users/${encodeURIComponent(userId)}`, { method: 'PATCH', body: payload, staffAuth: true }); },
  deleteScan(sessionId) { return this.request(`/api/admin/scans/${encodeURIComponent(sessionId)}`, { method: 'DELETE', staffAuth: true }); },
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
