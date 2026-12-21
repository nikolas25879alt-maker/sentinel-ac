// site/js/config.js
// Set DEFAULT_API_BASE to your deployed Cloudflare Worker URL (e.g. "https://sentinel-ac-api.your-subdomain.workers.dev").
// Users can also override it in Dashboard -> Connection Settings (saved in localStorage).

window.SENTINEL_CONFIG = {
  BRAND_NAME: 'sentinel',
  BRAND_TLD: '.ac',
  CURRENT_VERSION: '3.7.1',
  DEFAULT_API_BASE: 'https://sentinel-ac-api.nikolas25879alt.workers.dev',
};

window.getApiBase = function getApiBase() {
  const saved = localStorage.getItem('sentinel_api_base');
  const base = (saved !== null ? saved : window.SENTINEL_CONFIG.DEFAULT_API_BASE).trim();
  return base.replace(/\/+$/, '');
};

window.getStaffToken = function getStaffToken() {
  return (localStorage.getItem('sentinel_staff_token') || '').trim();
};

window.setConnectionConfig = function setConnectionConfig(apiBase, staffToken) {
  localStorage.setItem('sentinel_api_base', (apiBase || '').trim().replace(/\/+$/, ''));
  if (typeof staffToken === 'string') {
    localStorage.setItem('sentinel_staff_token', staffToken.trim());
  }
};
