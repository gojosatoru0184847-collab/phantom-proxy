'use strict';
const net = require('node:net');

function createTcpRelay(cfg, stats, log, engine) {
  const sessions = new Set();

  function process(dir, data) {
    if (!engine) return [data];
    const result = engine.apply(dir, data);
    engine.capture(dir, data, { matched: result.matched });
    if (result.matched.length) stats.tcp_mutated = (stats.tcp_mutated || 0) + 1;
    if (!result.payloads.length) stats.tcp_drop = (stats.tcp_drop || 0) + 1;
    return result.payloads;
  }

  const server = net.createServer({ allowHalfOpen: true }, client => {
    if (sessions.size >= cfg.maxSessions) return client.destroy();
    const upstream = net.createConnection({
      host: cfg.relayHost, port: cfg.relayTcp, allowHalfOpen: true,
    });
    const session = { client, upstream };
    sessions.add(session);
    let cleaned = false;
    function cleanup() {
      if (cleaned) return;
      cleaned = true;
      sessions.delete(session);
      client.destroy();
      upstream.destroy();
    }
    client.setTimeout(cfg.idleMs, cleanup);
    upstream.setTimeout(cfg.idleMs, cleanup);
    client.on('error', cleanup);
    upstream.on('error', error => {
      log('warn', 'TCP upstream: ' + error.message);
      cleanup();
    });
    client.on('close', cleanup);
    upstream.on('close', cleanup);
    // Manual piping so every chunk passes the rules; half-close is preserved.
    client.on('data', data => {
      stats.tcp_rx += data.length;
      for (const payload of process('c2s', data)) upstream.write(payload);
    });
    upstream.on('data', data => {
      stats.tcp_tx += data.length;
      for (const payload of process('s2c', data)) client.write(payload);
    });
    client.on('end', () => upstream.end());
    upstream.on('end', () => client.end());
  });
  return {
    server,
    count: () => sessions.size,
    close() {
      for (const { client, upstream } of sessions) {
        client.destroy();
        upstream.destroy();
      }
      try { server.close(); } catch {}
    },
  };
}
module.exports = { createTcpRelay };
