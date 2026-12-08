'use strict';
// Read-only packet viewer for a SHARE_TOKEN link: /share?token=...
const params = new URLSearchParams(location.search);
const token = params.get('token') || params.get('share') || '';
const $ = id => document.getElementById(id);

function fmtPacket(p) {
  const r = p.rudp;
  const tag = r ? (r.isRudp ? 'RUDP seq=' + r.seq + ' cmd=0x' + r.cmd.toString(16).padStart(4, '0')
    : 'CTRL cmd=0x' + r.cmd.toString(16).padStart(4, '0')) : '';
  const time = new Date(p.at).toLocaleTimeString();
  return time + ' ' + p.dir + ' ' + (p.dst || '') + ' ' + p.len + 'b ' + tag +
    ' ' + String(p.hex || '').slice(0, 160);
}

async function fetchJson(path) {
  const sep = path.includes('?') ? '&' : '?';
  const res = await fetch(path + sep + 'share=' + encodeURIComponent(token), { cache: 'no-store' });
  if (!res.ok) throw new Error((await res.json().catch(() => ({}))).error || ('HTTP ' + res.status));
  return res.json();
}

async function refresh() {
  if (!token) { $('status-badge').textContent = 'thiếu token'; return; }
  try {
    const [msg, pkt] = await Promise.all([
      fetchJson('/api/v1/rudp/messages'),
      fetchJson('/api/v1/packets?rudp=1&limit=150'),
    ]);
    $('status-badge').textContent = 'trực tiếp';
    const mlines = (msg.messages || []).map(m =>
      m.hex + (m.label ? ' ' + m.label : '') + ' x' + m.count +
      ' s2c=' + m.s2c + ' c2s=' + m.c2s + ' len ' + m.minLen + '-' + m.maxLen +
      (m.endpoints[0] ? ' @' + m.endpoints[0].dst : ''));
    $('rudp-box').textContent = mlines.join('\n') || 'chưa có gói RUDP';
    const plines = (pkt.packets || []).map(fmtPacket);
    $('packets-box').textContent = plines.join('\n') || 'chưa có gói';
  } catch (error) {
    $('status-badge').textContent = error.message;
  }
}
refresh();
setInterval(refresh, 3000);
