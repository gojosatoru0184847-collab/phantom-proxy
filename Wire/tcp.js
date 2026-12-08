'use strict';
const net = require('node:net');

function createDelayedWriter(sock) {
  let pending = 0;
  let endPending = false;
  const timers = new Set();

  function safeWrite(payload) {
    if (sock.destroyed || !sock.writable) return;
    try {
      sock.write(payload);
    } catch {}
  }

  return {
    writeAll(result) {
      result.payloads.forEach((payload, i) => {
        const delay = result.delays[i] || 0;
        if (delay > 0) {
          pending += 1;
          const timer = setTimeout(() => {
            timers.delete(timer);
            pending -= 1;
            safeWrite(payload);
            if (pending === 0 && endPending && !sock.destroyed && sock.writable) {
              try { sock.end(); } catch {}
            }
          }, delay);
          timer.unref();
          timers.add(timer);
        } else {
          safeWrite(payload);
        }
      });
    },
    end() {
      if (pending > 0) {
        endPending = true;
      } else if (!sock.destroyed && sock.writable) {
        try { sock.end(); } catch {}
      }
    },
    clear() {
      for (const timer of timers) clearTimeout(timer);
      timers.clear();
      pending = 0;
      endPending = false;
    },
  };
}

function createTcpRelay(cfg, stats, log, engine) {
  const sessions = new Set();

  function process(dir, data) {
    if (!engine) return { payloads: [data], delays: [0] };
    const result = engine.apply(dir, data, '', { parsedHeader: null });
    engine.capture(dir, data, { proto: 'tcp', matched: result.matched });
    if (result.matched.length) stats.tcp_mutated = (stats.tcp_mutated || 0) + 1;
    if (!result.payloads.length) stats.tcp_drop = (stats.tcp_drop || 0) + 1;
    return result;
  }

  const server = net.createServer({ allowHalfOpen: true }, client => {
    if (sessions.size >= cfg.maxSessions) return client.destroy();
    const upstream = net.createConnection({
      host: cfg.relayHost, port: cfg.relayTcp, allowHalfOpen: true,
    });
    const upWriter = createDelayedWriter(upstream);
    const clientWriter = createDelayedWriter(client);
    const session = { client, upstream, upWriter, clientWriter };
    sessions.add(session);
    let cleaned = false;
    function cleanup() {
      if (cleaned) return;
      cleaned = true;
      sessions.delete(session);
      upWriter.clear();
      clientWriter.clear();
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
    // Manual piping so every chunk passes the rules; half-close waits for delayed writes.
    client.on('data', data => {
      stats.tcp_rx += data.length;
      upWriter.writeAll(process('c2s', data));
    });
    upstream.on('data', data => {
      stats.tcp_tx += data.length;
      clientWriter.writeAll(process('s2c', data));
    });
    client.on('end', () => upWriter.end());
    upstream.on('end', () => clientWriter.end());
  });

  return {
    server,
    count: () => sessions.size,
    close() {
      for (const session of Array.from(sessions)) {
        session.upWriter.clear();
        session.clientWriter.clear();
        session.client.destroy();
        session.upstream.destroy();
      }
      sessions.clear();
      try { server.close(); } catch {}
    },
  };
}

module.exports = { createTcpRelay, createDelayedWriter };
