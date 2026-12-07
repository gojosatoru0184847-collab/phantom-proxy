'use strict';
(() => {
  let key = '';
  try { key = sessionStorage.getItem('volt-api-key') || ''; } catch {}
  window.VoltAuth = {
    headers() { return key ? { 'X-Api-Key': key } : {}; },
  };
  const input = document.getElementById('api-key');
  input.value = key;
  document.getElementById('auth-form').addEventListener('submit', event => {
    event.preventDefault();
    key = input.value;
    try {
      if (key) sessionStorage.setItem('volt-api-key', key);
      else sessionStorage.removeItem('volt-api-key');
    } catch {}
    window.dispatchEvent(new Event('volt-auth'));
  });
})();
