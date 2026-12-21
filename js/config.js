// js/config.js
// SentinelAC frontend configuration & Admin Token storage helpers.

window.SENTINEL_CONFIG = {
  BRAND_NAME: 'sentinel',
  BRAND_TLD: '.ac',
  CURRENT_VERSION: '4.2.0',
  DEFAULT_API_BASE: 'https://sentinel-ac-api.nikolas25879alt.workers.dev',
};

window.getApiBase = function getApiBase() {
  const saved = localStorage.getItem('sentinel_api_base');
  const base = (saved !== null && saved.trim() ? saved : window.SENTINEL_CONFIG.DEFAULT_API_BASE).trim();
  return base.replace(/\/+$/, '');
};

window.getStaffToken = function getStaffToken() {
  return (localStorage.getItem('sentinel_staff_token') || '').trim();
};

window.setConnectionConfig = function setConnectionConfig(apiBase, staffToken) {
  const cleanedBase = (apiBase || window.SENTINEL_CONFIG.DEFAULT_API_BASE).trim().replace(/\/+$/, '');
  localStorage.setItem('sentinel_api_base', cleanedBase);
  if (typeof staffToken === 'string') {
    localStorage.setItem('sentinel_staff_token', staffToken.trim());
  }
};

window.clearStaffToken = function clearStaffToken() {
  localStorage.removeItem('sentinel_staff_token');
};
