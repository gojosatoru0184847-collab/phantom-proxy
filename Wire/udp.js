'use strict';
const dgram = require('node:dgram');

function createUdpRelay(cfg, stats, log, engine) {
  const server = dgram.createSocket('udp4');
  const sessions = new Map();
  let stopping = false;

  // Run one datagram through the rule engine; capture the original bytes.
  function process(dir, data) {
    if (!engine) return { payloads: [data], delays: [0] };
    const result = engine.apply(dir, data);
    engine.capture(dir, data, { matched: result.matched });
    if (result.matched.length) stats.udp_mutated = (stats.udp_mutated || 0) + 1;
    if (!result.payloads.length) stats.udp_drop = (stats.udp_drop || 0) + 1;
    return result;
  }

  function remove(key, session) {
    if (sessions.get(key) !== session) return;
    sessions.delete(key);
    clearTimeout(session.timer);
    try { session.socket.close(); } catch {}
  }

  function refresh(key, session) {
    clearTimeout(session.timer);
    session.timer = setTimeout(() => remove(key, session), cfg.idleMs);
    session.timer.unref();
  }

  function forward(session, data) {
    session.socket.send(data, error => {
      if (error) log('warn', 'UDP upstream: ' + error.message);
      else stats.udp_tx++;
    });
  }

  server.on('message', (data, remote) => {
    if (stopping || data.length > 65507) return;
    stats.udp_rx++;
    const result = process('c2s', data);
    if (!result.payloads.length) return;
    const key = remote.address + ':' + remote.port;
    let session = sessions.get(key);
    if (!session) {
      if (sessions.size >= cfg.maxSessions) return;
      session = { socket: dgram.createSocket('udp4'), ready: false, queue: [], bytes: 0 };
      sessions.set(key, session);
      session.socket.on('error', error => {
        log('warn', 'UDP upstream: ' + error.message);
        remove(key, session);
      });
      session.socket.on('message', reply => {
        if (stopping || sessions.get(key) !== session) return;
        refresh(key, session);
        const replyResult = process('s2c', reply);
        replyResult.payloads.forEach((payload, i) => {
          const go = () => server.send(payload, remote.port, remote.address, error => {
            if (!error) stats.udp_tx++;
          });
          const delay = replyResult.delays[i] || 0;
          if (delay > 0) setTimeout(go, delay).unref();
          else go();
        });
      });
      // One upstream socket per client; replies are never broadcast.
      session.socket.connect(cfg.relayUdp, cfg.relayHost, () => {
        if (stopping || sessions.get(key) !== session) return;
        session.ready = true;
        for (const payload of session.queue) forward(session, payload);
        session.queue = [];
        session.bytes = 0;
      });
    }
    refresh(key, session);
    result.payloads.forEach((payload, i) => {
      const delay = result.delays[i] || 0;
      if (session.ready) {
        if (delay > 0) setTimeout(() => forward(session, payload), delay).unref();
        else forward(session, payload);
      } else if (session.bytes + payload.length <= 1048576) {
        session.queue.push(Buffer.from(payload));
        session.bytes += payload.length;
      }
    });
  });
  return {
    server,
    count: () => sessions.size,
    close() {
      stopping = true;
      for (const [key, session] of sessions) remove(key, session);
      try { server.close(); } catch {}
    },
  };
}
module.exports = { createUdpRelay };
