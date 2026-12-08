'use strict';
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { authorized } = require('../Login/auth');

const assets = {
  '/': ['Frontend/index.html', 'text/html; charset=utf-8'],
  '/index.html': ['Frontend/index.html', 'text/html; charset=utf-8'],
  '/dashboard': ['Frontend/index.html', 'text/html; charset=utf-8'],
  '/login': ['Frontend/index.html', 'text/html; charset=utf-8'],
  '/style.css': ['Frontend/style.css', 'text/css; charset=utf-8'],
  '/app.js': ['Dashboard/app.js', 'text/javascript; charset=utf-8'],
  '/login.js': ['Login/browser.js', 'text/javascript; charset=utf-8'],
  '/api/openapi.json': ['Api/openapi.json', 'application/json; charset=utf-8'],
  '/share': ['Frontend/share.html', 'text/html; charset=utf-8'],
  '/share.js': ['Dashboard/share.js', 'text/javascript; charset=utf-8'],
};

function send(res, status, body, type = 'application/json; charset=utf-8') {
  if (res.destroyed) return;
  const value = Buffer.isBuffer(body) ? body : Buffer.from(JSON.stringify(body));
  res.writeHead(status, {
    'Content-Type': type, 'Content-Length': value.length, 'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    'Access-Control-Allow-Origin': '*',
  });
  res.end(value);
}

async function readJson(req) {
  let size = 0;
  const chunks = [];
  for await (const chunk of req) {
    size += chunk.length;
    if (size <= 8192) chunks.push(chunk);
  }
  if (size > 8192) throw Object.assign(new Error('too_large'), { status: 413 });
  try { return JSON.parse(Buffer.concat(chunks).toString('utf8')); }
  catch { throw Object.assign(new Error('bad_json'), { status: 400 }); }
}

function createRouter(cfg, features, stats, connections, log, engine) {
  const subscribers = new Set();
  function broadcast(event, data) {
    const message = 'event: ' + event + '\ndata: ' + JSON.stringify(data) + '\n\n';
    for (const response of subscribers) {
      if (response.destroyed || !response.write(message)) {
        subscribers.delete(response);
        response.end();
      }
    }
  }
  function auth(req, res) {
    if (authorized(req, cfg.secret)) return true;
    send(res, 401, { error: 'unauthorized' });
    return false;
  }
  // Read-only access for shared links: ?share=<SHARE_TOKEN> on GET endpoints only.
  function shareAuth(req, res, parsed) {
    const share = parsed.searchParams.get('share') || '';
    if (share && cfg.shareToken) {
      const supplied = Buffer.from(share, 'utf8');
      const expected = Buffer.from(cfg.shareToken, 'utf8');
      if (supplied.length === expected.length && crypto.timingSafeEqual(supplied, expected)) return true;
    }
    return auth(req, res);
  }

  async function handle(req, res) {
    stats.http_req++;
    const parsed = new URL(req.url, 'http://localhost');
    const route = parsed.pathname;
    const query = parsed.searchParams;
    const method = req.method;
    if (method === 'OPTIONS') {
      res.writeHead(204, {
        'Access-Control-Allow-Origin': '*',
        'Access-Control-Allow-Methods': 'GET,POST,DELETE,OPTIONS',
        'Access-Control-Allow-Headers': 'Content-Type,X-Api-Key',
        'Content-Length': '0',
      });
      return res.end();
    }
    if (method === 'GET' && Object.hasOwn(assets, route)) {
      const [file, type] = assets[route];
      return send(res, 200, fs.readFileSync(path.join(cfg.root, file)), type);
    }
    if (method === 'GET' && route === '/favicon.ico') return send(res, 204, Buffer.alloc(0));
    if (method === 'GET' && route === '/api/v1/health')
      return send(res, 200, {
        status: 'ok', mode: 'proxy', runtime: 'nodejs',
        uptime_s: Math.floor((Date.now() - stats.start) / 1000),
        connections: connections(),
        relay: { host: cfg.relayHost, udp: cfg.relayUdp, tcp: cfg.relayTcp },
      });
    if (method === 'GET' && route === '/api/v1/session')
      return send(res, 200, { auth_required: Boolean(cfg.secret) });
    if (method === 'GET' && route === '/api/v1/stats') {
      if (!auth(req, res)) return;
      return send(res, 200, {
        ...stats, uptime_s: Math.floor((Date.now() - stats.start) / 1000),
        connections: connections(),
      });
    }
    if (method === 'GET' && route === '/api/v1/features')
      return send(res, 200, { mode: 'proxy', state_only: true, features: features.snapshot() });
    if (method === 'POST' && route === '/api/v1/features') {
      if (!auth(req, res)) return;
      const contentType = (req.headers['content-type'] || '').split(';')[0].trim().toLowerCase();
      if (contentType !== 'application/json') return send(res, 415, { error: 'json_required' });
      const data = await readJson(req);
      if (!data || Array.isArray(data) || typeof data !== 'object' ||
          !features.set(data.feature, data.enabled))
        return send(res, 400, { error: 'invalid_feature_or_enabled' });
      broadcast('feature', { feature: data.feature, enabled: data.enabled });
      return send(res, 200, { mode: 'proxy', feature: data.feature, enabled: data.enabled });
    }
    if (method === 'DELETE' && route === '/api/v1/features') {
      if (!auth(req, res)) return;
      const snapshot = features.reset();
      broadcast('reset', { features: snapshot });
      return send(res, 200, { mode: 'proxy', features: snapshot });
    }
    // ---- packet rules: match bytes on the relay and drop / replace / replay ----
    if (method === 'GET' && route === '/api/v1/profiles') {
      if (!auth(req, res)) return;
      return send(res, 200, { profiles: engine.profiles() });
    }
    if (method === 'GET' && route === '/api/v1/rules') {
      if (!auth(req, res)) return;
      return send(res, 200, { rules: engine.list() });
    }
    if (method === 'POST' && route === '/api/v1/rules') {
      if (!auth(req, res)) return;
      const data = await readJson(req);
      const rule = engine.add(data);
      if (!rule) return send(res, 400, { error: 'invalid_rule' });
      broadcast('rules', { rules: engine.list() });
      return send(res, 201, { rule });
    }
    if (method === 'DELETE' && route === '/api/v1/rules') {
      if (!auth(req, res)) return;
      const data = await readJson(req);
      if (!data || !engine.remove(data.id)) return send(res, 404, { error: 'rule_not_found' });
      broadcast('rules', { rules: engine.list() });
      return send(res, 200, { ok: true });
    }
    if (method === 'POST' && route === '/api/v1/rules/reset') {
      if (!auth(req, res)) return;
      engine.reset();
      broadcast('rules', { rules: [] });
      return send(res, 200, { rules: [] });
    }
    if (method === 'POST' && route === '/api/v1/rules/toggle') {
      if (!auth(req, res)) return;
      const data = await readJson(req);
      if (!data || !engine.setEnabled(data.id, data.enabled)) return send(res, 404, { error: 'rule_not_found' });
      broadcast('rules', { rules: engine.list() });
      return send(res, 200, { rules: engine.list() });
    }
    // ---- captured packet ring (original bytes before the rules) ----
    if (method === 'GET' && route === '/api/v1/packets') {
      if (!shareAuth(req, res, parsed)) return;
      return send(res, 200, {
        packets: engine.packets({
          dir: query.get('dir') || undefined,
          dst: query.get('dst') || undefined,
          rudp: query.get('rudp') || undefined,
          cmd: query.get('cmd') || undefined,
          limit: query.get('limit') || undefined,
        }),
      });
    }
    if (method === 'POST' && route === '/api/v1/packets/clear') {
      if (!auth(req, res)) return;
      engine.clearPackets();
      return send(res, 200, { ok: true });
    }
    // ---- RUDP session stats and runtime QQ-TEA key ----
    if (method === 'GET' && route === '/api/v1/rudp/status') {
      if (!auth(req, res)) return;
      return send(res, 200, engine.rudpStats());
    }
    if (method === 'POST' && route === '/api/v1/rudp/key') {
      if (!auth(req, res)) return;
      const data = await readJson(req);
      if (!data || Array.isArray(data) || typeof data !== 'object') return send(res, 400, { error: 'invalid_tea_key' });
      const info = engine.setTeaKey(data.key !== undefined ? data.key : '');
      if (!info) return send(res, 400, { error: 'invalid_tea_key' });
      broadcast('rudp_key', info);
      return send(res, 200, info);
    }
    if (method === 'GET' && route === '/api/v1/rudp/messages') {
      if (!shareAuth(req, res, parsed)) return;
      return send(res, 200, engine.rudpMessages());
    }
    if (method === 'POST' && route === '/api/v1/rudp/labels') {
      if (!auth(req, res)) return;
      const data = await readJson(req);
      const out = engine.setRudpLabel(data && data.cmd, data && data.label);
      if (!out) return send(res, 400, { error: 'invalid_cmd' });
      broadcast('rudp_labels', out);
      return send(res, 200, out);
    }
    // ---- export / import the whole rule set as JSON ----
    if (method === 'GET' && route === '/api/v1/rules/export') {
      if (!auth(req, res)) return;
      const body = Buffer.from(engine.exportRules());
      res.writeHead(200, {
        'Content-Type': 'application/json; charset=utf-8',
        'Content-Disposition': 'attachment; filename="phantom-rules.json"',
        'Content-Length': body.length,
        'Access-Control-Allow-Origin': '*',
      });
      return res.end(body);
    }
    if (method === 'POST' && route === '/api/v1/rules/import') {
      if (!auth(req, res)) return;
      const data = await readJson(req);
      const imported = engine.importRules(data);
      broadcast('rules', { rules: engine.list() });
      return send(res, 200, { imported, rules: engine.list() });
    }
    if (method === 'GET' && route === '/api/v1/captures') {
      const captures = features.names.map(feature => {
        const file = 'udp_' + feature + '.txt';
        const filename = path.join(cfg.root, 'Udp', file);
        return { feature, file, bytes: fs.statSync(filename).size, synthetic: true };
      });
      return send(res, 200, { mode: 'proxy', captures });
    }
    if (method === 'GET' && route === '/api/v1/happ/config') {
      if (!auth(req, res)) return;
      try { return send(res, 200, JSON.parse(fs.readFileSync(cfg.happPath, 'utf8'))); }
      catch { return send(res, 404, { error: 'config_not_found' }); }
    }
    if (method === 'GET' && route === '/api/v1/events') {
      res.writeHead(200, {
        'Content-Type': 'text/event-stream', 'Cache-Control': 'no-cache',
        'Connection': 'keep-alive', 'X-Accel-Buffering': 'no',
        'Access-Control-Allow-Origin': '*',
      });
      res.write('data: ' + JSON.stringify({ connected: true, features: features.snapshot() }) + '\n\n');
      subscribers.add(res);
      const heartbeat = setInterval(() => {
        if (!res.write(': ping\n\n')) res.end();
      }, 15000);
      heartbeat.unref();
      res.on('close', () => { clearInterval(heartbeat); subscribers.delete(res); });
      return;
    }
    return send(res, 404, { error: 'not_found' });
  }
  return {
    handle(req, res) {
      handle(req, res).catch(error => {
        log('warn', 'HTTP: ' + error.message);
        send(res, error.status || 500, { error: error.status ? error.message : 'internal_error' });
      });
    },
    close() {
      for (const response of subscribers) response.end();
      subscribers.clear();
    },
  };
}
module.exports = { createRouter };
