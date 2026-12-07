'use strict';
const $ = id => document.getElementById(id);
const featureState = {};
let captures = [];
const profileState = {};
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
  const featureSelect = $('rule-feature');
  if (featureSelect) {
    const keep = featureSelect.value;
    featureSelect.replaceChildren(new Option('always', ''), ...Object.keys(features).map(name => new Option(name, name)));
    featureSelect.value = keep && (keep in features) ? keep : '';
  }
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
    const own = profileState[name];
    subtitle.textContent = (capture ? (capture.bytes / 1024).toFixed(1) + ' KiB · ' : '') +
      (own ? own + ' rule proxy' : 'proxy khong ho tro');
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
      tcp_rx: 's-tcp-rx', tcp_tx: 's-tcp-tx', udp_mutated: 's-udp-mut',
      udp_drop: 's-udp-drop', http_req: 's-http',
    })) $(id).textContent = stats[field] ?? '—';
    $('auth-status').textContent = 'API disambungkan.';
  } catch (error) {
    $('auth-status').textContent = error.message === 'unauthorized'
      ? 'Masukkan API key daripada .env server.' : error.message;
  }
}

// ---- packet rules ----
function renderRules(rules) {
  const list = $('rules-list');
  list.replaceChildren();
  if (!rules.length) {
    const empty = document.createElement('p');
    empty.className = 'feat-sub';
    empty.textContent = 'chua co rule';
    list.appendChild(empty);
    return;
  }
  for (const rule of rules) {
    const row = document.createElement('div');
    row.className = 'feat-row';
    const info = document.createElement('div');
    const title = document.createElement('div');
    title.className = 'feat-name';
    title.textContent = '#' + rule.id + ' ' + rule.dir + ' ' + rule.match +
      (rule.action === 'drop' ? ' -> drop'
        : rule.action === 'delay' ? ' -> delay ' + rule.delayMs + 'ms'
        : ' -> ' + rule.replace + ' (' + rule.action + (rule.count > 1 ? ' x' + rule.count : '') + ')');
    const subtitle = document.createElement('div');
    subtitle.className = 'feat-sub';
    subtitle.textContent = 'khop ' + rule.hits + ' lan' +
      (rule.feature ? ' · feature ' + rule.feature : '') +
      (rule.dst ? ' · dst ' + rule.dst : '') +
      (rule.stop ? ' · stop' : '') +
      (rule.offset != null ? ' · offset ' + rule.offset : '');
    info.append(title, subtitle);
    const actions = document.createElement('div');
    actions.style.display = 'flex';
    actions.style.gap = '8px';
    const toggle = document.createElement('button');
    toggle.className = 'btn';
    toggle.textContent = rule.enabled ? 'ON' : 'OFF';
    toggle.addEventListener('click', async () => {
      toggle.disabled = true;
      try { renderRules((await api('rules/toggle', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ id: rule.id, enabled: !rule.enabled }),
      })).rules); } catch (error) { log(error.message, 'err'); toggle.disabled = false; }
    });
    const del = document.createElement('button');
    del.className = 'btn danger';
    del.textContent = 'Xoa';
    del.addEventListener('click', async () => {
      del.disabled = true;
      try {
        await api('rules', {
          method: 'DELETE', headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ id: rule.id }),
        });
        await loadRules();
      } catch (error) { log(error.message, 'err'); del.disabled = false; }
    });
    actions.append(toggle, del);
    row.append(info, actions);
    list.appendChild(row);
  }
}

async function loadRules() {
  try { renderRules((await api('rules')).rules); }
  catch (error) { $('rule-status').textContent = error.message; }
}

function renderPackets(packets) {
  const lines = packets.slice(-20).map(packet =>
    new Date(packet.at).toLocaleTimeString() + ' ' + packet.dir + ' ' + packet.len + 'b ' +
    packet.hex + (packet.matched.length ? '  [rule ' + packet.matched.join(',') + ']' : ''));
  $('packets-box').textContent = lines.join('\n') || 'chua co packet';
}

async function loadPackets() {
  try { renderPackets((await api('packets')).packets); }
  catch (error) { $('packets-box').textContent = error.message; }
}

$('btn-rule-add').addEventListener('click', async () => {
  const rule = {
    dir: $('rule-dir').value,
    match: $('rule-match').value.trim(),
    action: $('rule-action').value,
    count: Number($('rule-count').value) || 1,
    stop: $('rule-stop').checked,
  };
  if ($('rule-feature').value) rule.feature = $('rule-feature').value;
  if ($('rule-dst').value.trim()) rule.dst = $('rule-dst').value.trim();
  if (rule.action !== 'drop' && rule.action !== 'delay') rule.replace = $('rule-replace').value.trim();
  if (rule.action === 'delay') rule.delay_ms = Number($('rule-delay').value) || 100;
  const offset = $('rule-offset').value.trim();
  if (offset !== '') rule.offset = Number(offset);
  $('btn-rule-add').disabled = true;
  try {
    const result = await api('rules', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(rule),
    });
    $('rule-status').textContent = 'da them rule #' + result.rule.id;
    $('rule-match').value = '';
    $('rule-replace').value = '';
    await loadRules();
  } catch (error) { $('rule-status').textContent = error.message; }
  finally { $('btn-rule-add').disabled = false; }
});
$('btn-packets-refresh').addEventListener('click', loadPackets);
$('btn-rules-export').addEventListener('click', () => window.open('/api/v1/rules/export', '_blank'));
$('btn-rules-import').addEventListener('click', () => $('rules-file').click());
$('rules-file').addEventListener('change', async event => {
  const file = event.target.files[0];
  if (!file) return;
  try {
    const data = JSON.parse(await file.text());
    const result = await api('rules/import', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(data),
    });
    $('rule-status').textContent = 'da nhap ' + result.imported + ' rule';
    renderRules(result.rules);
  } catch (error) { $('rule-status').textContent = error.message; }
  event.target.value = '';
});
$('btn-packets-clear').addEventListener('click', async () => {
  try { await api('packets/clear', { method: 'POST' }); await loadPackets(); }
  catch (error) { $('packets-box').textContent = error.message; }
});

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
  stream.addEventListener('rules', event => {
    try { renderRules(JSON.parse(event.data).rules || []); } catch {}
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
    const [health, features, metadata, profiles] = await Promise.all([
      api('health'), api('features'), api('captures'), api('profiles'),
    ]);
    for (const rule of metadata.profiles || []) {
      if (rule.feature) profileState[rule.feature] = (profileState[rule.feature] || 0) + 1;
    }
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
  await Promise.allSettled([pollStats(), loadConfig(), loadRules(), loadPackets()]);
}
init();
