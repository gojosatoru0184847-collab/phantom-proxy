'use strict';
const $ = id => document.getElementById(id);
const featureState = {};
let captures = [];
let stream;
let retryTimer;
let stopped = false;

async function api(route, options = {}) {
  const response = await fetch('/api/v1/' + route, {
    ...options,
    headers: { ...options.headers, ...window.VoltAuth.headers() },
  });
  const data = await response.json();
  if (!response.ok) throw new Error(data.error || 'HTTP ' + response.status);
  return data;
}

function log(message, level = '') {
  const box = $('log-box');
  const line = document.createElement('div');
  line.className = 'log-line ' + level;
  line.textContent = '[' + new Date().toLocaleTimeString() + '] ' + message;
  box.appendChild(line);
  while (box.children.length > 200) box.firstChild.remove();
  box.scrollTop = box.scrollHeight;
}

function renderFeatures(features) {
  const list = $('features-list');
  list.replaceChildren();
  for (const [name, enabled] of Object.entries(features)) {
    featureState[name] = enabled;
    const capture = captures.find(item => item.feature === name);
    const row = document.createElement('div');
    row.className = 'feat-row';
    const info = document.createElement('div');
    const title = document.createElement('div');
    title.className = 'feat-name';
    title.textContent = name.replaceAll('_', ' ');
    const subtitle = document.createElement('div');
    subtitle.className = 'feat-sub';
    subtitle.textContent = (capture ? (capture.bytes / 1024).toFixed(1) + ' KiB · ' : '') + 'synthetic';
    info.append(title, subtitle);
    const label = document.createElement('label');
    label.className = 'tog';
    label.setAttribute('aria-label', name);
    const checkbox = document.createElement('input');
    checkbox.type = 'checkbox';
    checkbox.checked = enabled;
    const track = document.createElement('div');
    track.className = 'tog-track';
    const thumb = document.createElement('div');
    thumb.className = 'tog-thumb';
    track.appendChild(thumb);
    label.append(checkbox, track);
    checkbox.addEventListener('change', async () => {
      const requested = checkbox.checked;
      checkbox.disabled = true;
      try {
        const result = await api('features', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ feature: name, enabled: requested }),
        });
        featureState[name] = result.enabled;
        checkbox.checked = result.enabled;
      } catch (error) {
        checkbox.checked = Boolean(featureState[name]);
        log(error.message, 'err');
      } finally { checkbox.disabled = false; }
    });
    row.append(info, label);
    list.appendChild(row);
  }
}

function updateFeature(name, enabled) {
  featureState[name] = enabled;
  for (const label of document.querySelectorAll('.tog')) {
    if (label.getAttribute('aria-label') === name) label.querySelector('input').checked = enabled;
  }
}

async function pollStats() {
  try {
    const stats = await api('stats');
    for (const [field, id] of Object.entries({
      uptime_s: 's-uptime', udp_rx: 's-udp-rx', udp_tx: 's-udp-tx',
      tcp_rx: 's-tcp-rx', tcp_tx: 's-tcp-tx', http_req: 's-http',
    })) $(id).textContent = stats[field] ?? '—';
    $('auth-status').textContent = 'API disambungkan.';
  } catch (error) {
    $('auth-status').textContent = error.message === 'unauthorized'
      ? 'Masukkan API key daripada .env server.' : error.message;
  }
}

async function loadConfig() {
  try { $('cfg-box').textContent = JSON.stringify(await api('happ/config'), null, 2); }
  catch (error) { $('cfg-box').textContent = error.message; }
}

function connectEvents() {
  if (stopped) return;
  if (stream) stream.close();
  clearTimeout(retryTimer);
  stream = new EventSource('/api/v1/events');
  stream.onopen = () => {
    $('conn-badge').textContent = 'online';
    $('conn-badge').className = 'badge ok';
  };
  stream.onerror = () => {
    $('conn-badge').textContent = 'offline';
    $('conn-badge').className = 'badge err';
    stream.close();
    if (!stopped) retryTimer = setTimeout(connectEvents, 3000);
  };
  stream.onmessage = event => {
    try {
      const data = JSON.parse(event.data);
      if (data.features) renderFeatures(data.features);
    } catch (error) { log(error.message, 'err'); }
  };
  stream.addEventListener('feature', event => {
    const data = JSON.parse(event.data);
    updateFeature(data.feature, data.enabled);
    log(data.feature + ' → ' + (data.enabled ? 'ON' : 'OFF'), data.enabled ? 'ok' : 'inf');
  });
  stream.addEventListener('reset', event => {
    const data = JSON.parse(event.data);
    for (const [name, enabled] of Object.entries(data.features)) updateFeature(name, enabled);
    log('Semua feature direset.', 'inf');
  });
}

$('btn-reset').addEventListener('click', async () => {
  $('btn-reset').disabled = true;
  try {
    const result = await api('features', { method: 'DELETE' });
    renderFeatures(result.features);
  } catch (error) { log(error.message, 'err'); }
  finally { $('btn-reset').disabled = false; }
});
window.addEventListener('volt-auth', () => Promise.allSettled([pollStats(), loadConfig()]));
const polling = setInterval(pollStats, 5000);
window.addEventListener('pagehide', () => {
  stopped = true;
  clearInterval(polling);
  clearTimeout(retryTimer);
  if (stream) stream.close();
});
// pagehide juga berlaku apabila browser menyimpan halaman dalam back-forward cache.
window.addEventListener('pageshow', event => { if (event.persisted) location.reload(); });

async function init() {
  try {
    const [health, features, metadata] = await Promise.all([
      api('health'), api('features'), api('captures'),
    ]);
    captures = metadata.captures;
    renderFeatures(features.features);
    log('API online · ' + health.runtime, 'ok');
    connectEvents();
  } catch (error) {
    log(error.message, 'err');
    $('conn-badge').textContent = 'offline';
    $('conn-badge').className = 'badge err';
    retryTimer = setTimeout(init, 3000);
  }
  await Promise.allSettled([pollStats(), loadConfig()]);
}
init();
