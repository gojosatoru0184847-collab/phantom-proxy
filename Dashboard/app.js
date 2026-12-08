'use strict';
const $ = id => document.getElementById(id);
const featureState = {};
let captures = [];
let profileState = {};
let stream;
let retryTimer;
let pktTimer = null;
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

async function loadProfiles() {
  try {
    const data = await api('profiles');
    const counts = {};
    for (const rule of data.profiles || []) {
      if (rule.feature) counts[rule.feature] = (counts[rule.feature] || 0) + 1;
    }
    profileState = counts;
    if (Object.keys(featureState).length) renderFeatures({ ...featureState });
  } catch {}
}

function renderTeaInfo(info) {
  if (!info || !info.configured) {
    $('tea-status').textContent = 'TeaKey: chua cau hinh (header van auto-decode 1-byte XOR)';
  } else {
    $('tea-status').textContent = 'TeaKey: DA NAP (' + info.fingerprint + ', 16 bytes) -> dang giai ma RUDP payload';
  }
}

async function loadRudpStatus() {
  try {
    const data = await api('rudp/status');
    renderTeaInfo(data.teaKey);
    const lines = (data.endpoints || []).map(ep => {
      const cmds = Object.entries(ep.cmds || {}).map(([k, v]) => k + ':' + v).join(' ');
      return ep.dst + ' | rudp=' + ep.rudpPackets + ' ctrl=' + ep.ctrlPackets +
        ' dec=' + ep.decrypted + ' gaps=' + ep.seqGaps +
        (ep.lastXor != null ? ' xor=0x' + ep.lastXor.toString(16).padStart(2, '0') : '') +
        (cmds ? ' [' + cmds + ']' : '');
    });
    $('rudp-endpoints-box').textContent = lines.join('\n') || 'chua co RUDP session';
    await loadRudpMessages();
  } catch (error) {
    $('rudp-endpoints-box').textContent = error.message;
  }
}

async function loadRudpMessages() {
  try {
    const data = await api('rudp/messages');
    const lines = (data.messages || []).map(m =>
      m.hex + (m.label ? ' ' + m.label : '') + ' x' + m.count +
      ' s2c=' + m.s2c + ' c2s=' + m.c2s + ' len ' + m.minLen + '-' + m.maxLen +
      (m.decrypted ? ' dec=' + m.decrypted : '') +
      (m.endpoints[0] ? ' @' + m.endpoints[0].dst : ''));
    $('rudp-messages-box').textContent = lines.join('\n') || 'chua co goi RUDP';
  } catch (error) { $('rudp-messages-box').textContent = error.message; }
}

// ---- packet rules ----
function describeRule(rule) {
  const parts = ['#' + rule.id, rule.dir];
  if (rule.match) parts.push(rule.match);
  else if (rule.rudpOnly || rule.rudpCmd != null) parts.push('RUDP');
  else parts.push('*');
  if (rule.action === 'drop') parts.push('-> drop');
  else if (rule.action === 'delay') parts.push('-> delay ' + rule.delayMs + 'ms');
  else parts.push('-> ' + (rule.replace || '(same)') + ' (' + rule.action + (rule.count > 1 ? ' x' + rule.count : '') + ')');
  return parts.join(' ');
}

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
    title.textContent = describeRule(rule);
    const subtitle = document.createElement('div');
    subtitle.className = 'feat-sub';
    subtitle.textContent = 'khop ' + rule.hits + ' lan' +
      (rule.feature ? ' · feature ' + rule.feature : '') +
      (rule.dst ? ' · dst ' + rule.dst : '') +
      (rule.minLen != null || rule.maxLen != null ? ' · len ' + (rule.minLen ?? 0) + '..' + (rule.maxLen ?? '∞') : '') +
      (rule.rudpCmd != null ? ' · cmd 0x' + rule.rudpCmd.toString(16) : (rule.rudpOnly ? ' · RUDP' : '')) +
      (rule.decrypted ? ' · TEA dec' : '') +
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
  const lines = packets.slice(-30).map(packet => {
    const matched = Array.isArray(packet.matched) && packet.matched.length
      ? ' [rule ' + packet.matched.join(',') + ']' : '';
    const dst = packet.dst ? ' ' + packet.dst : '';
    let rudpTag = '';
    if (packet.rudp) {
      const r = packet.rudp;
      rudpTag = r.isRudp
        ? ' [RUDP seq=' + r.seq + ' ch=' + r.channel + ' fl=0x' + r.flags.toString(16) +
          ' cmd=0x' + r.cmd.toString(16).padStart(4, '0') + ' xor=0x' + r.xor.toString(16).padStart(2, '0') +
          (r.decHex ? ' dec=' + r.decHex : '') + ']'
        : ' [CTRL cmd=0x' + r.cmd.toString(16).padStart(4, '0') + ' xor=0x' + r.xor.toString(16).padStart(2, '0') + ']';
    }
    return new Date(packet.at).toLocaleTimeString() + ' ' + packet.dir + dst + ' ' +
      packet.len + 'b' + rudpTag + ' ' + packet.hex + matched;
  });
  $('packets-box').textContent = lines.join('\n') || 'chua co packet';
}

async function loadPackets() {
  const params = new URLSearchParams();
  const dir = $('pkt-filter-dir') ? $('pkt-filter-dir').value : '';
  const dst = $('pkt-filter-dst') ? $('pkt-filter-dst').value.trim() : '';
  const rudp = $('pkt-filter-rudp') ? $('pkt-filter-rudp').checked : false;
  const cmd = $('pkt-filter-cmd') ? $('pkt-filter-cmd').value.trim() : '';
  if (dir) params.set('dir', dir);
  if (dst) params.set('dst', dst);
  if (rudp) params.set('rudp', '1');
  if (cmd) params.set('cmd', cmd);
  const qs = params.toString();
  try { renderPackets((await api('packets' + (qs ? '?' + qs : ''))).packets); }
  catch (error) { $('packets-box').textContent = error.message; }
}

$('btn-tea-set').addEventListener('click', async () => {
  const key = $('tea-key-input').value.trim();
  $('btn-tea-set').disabled = true;
  try {
    const info = await api('rudp/key', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ key }),
    });
    renderTeaInfo(info);
    await Promise.allSettled([loadRudpStatus(), loadPackets()]);
  } catch (error) { $('tea-status').textContent = error.message; }
  finally { $('btn-tea-set').disabled = false; }
});

$('btn-tea-clear').addEventListener('click', async () => {
  try {
    const info = await api('rudp/key', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ key: '' }),
    });
    $('tea-key-input').value = '';
    renderTeaInfo(info);
    await Promise.allSettled([loadRudpStatus(), loadPackets()]);
  } catch (error) { $('tea-status').textContent = error.message; }
});

$('btn-rudp-refresh').addEventListener('click', loadRudpStatus);

$('btn-rudp-label').addEventListener('click', async () => {
  const raw = $('rudp-label-cmd').value.trim();
  const cmd = parseInt(raw, raw.toLowerCase().startsWith('0x') ? 16 : 10);
  const label = $('rudp-label-name').value.trim();
  try {
    await api('rudp/labels', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ cmd, label }),
    });
    $('rudp-label-cmd').value = '';
    $('rudp-label-name').value = '';
    await loadRudpMessages();
  } catch (error) { $('rudp-messages-box').textContent = error.message; }
});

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
  const minLen = $('rule-min-len') ? $('rule-min-len').value.trim() : '';
  const maxLen = $('rule-max-len') ? $('rule-max-len').value.trim() : '';
  const rudpCmd = $('rule-rudp-cmd') ? $('rule-rudp-cmd').value.trim() : '';
  if (minLen !== '') rule.min_len = Number(minLen);
  if (maxLen !== '') rule.max_len = Number(maxLen);
  if (rudpCmd !== '') rule.rudp_cmd = rudpCmd;
  if ($('rule-rudp-only') && $('rule-rudp-only').checked) rule.rudp_only = true;
  if ($('rule-decrypted') && $('rule-decrypted').checked) rule.decrypted = true;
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
$('pkt-filter-dir').addEventListener('change', loadPackets);
$('pkt-filter-rudp').addEventListener('change', loadPackets);
$('pkt-filter-cmd').addEventListener('change', loadPackets);
$('pkt-auto').addEventListener('change', () => {
  clearInterval(pktTimer);
  pktTimer = null;
  if ($('pkt-auto').checked) {
    pktTimer = setInterval(() => Promise.allSettled([loadPackets(), loadRudpStatus()]), 2000);
  }
});

$('btn-rules-export').addEventListener('click', async () => {
  try {
    const response = await fetch('/api/v1/rules/export', { headers: window.VoltAuth.headers() });
    if (!response.ok) throw new Error('HTTP ' + response.status);
    const blob = await response.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'phantom-rules.json';
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  } catch (error) { $('rule-status').textContent = error.message; }
});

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
  try { await api('packets/clear', { method: 'POST' }); await Promise.allSettled([loadPackets(), loadRudpStatus()]); }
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
  stream.addEventListener('rudp_key', event => {
    try { renderTeaInfo(JSON.parse(event.data)); } catch {}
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

function loadProtected() {
  return Promise.allSettled([pollStats(), loadConfig(), loadProfiles(), loadRules(), loadPackets(), loadRudpStatus()]);
}

window.addEventListener('volt-auth', loadProtected);
const polling = setInterval(pollStats, 5000);
window.addEventListener('pagehide', () => {
  stopped = true;
  clearInterval(polling);
  clearInterval(pktTimer);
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
  await loadProtected();
}
init();
