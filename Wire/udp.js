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
    engine.capture(dir, data, { proto: 'udp', matched: result.matched });
    if (result.matched.length) stats.udp_mutated = (stats.udp_mutated || 0) + 1;
    if (!result.payloads.length) stats.udp_drop = (stats.udp_drop || 0) + 1;
    return result;
  }

  function remove(key, session) {
    if (sessions.get(key) !== session) return;
    sessions.delete(key);
    session.closed = true;
    clearTimeout(session.timer);
    try { session.socket.close(); } catch {}
  }

  function refresh(key, session) {
    if (stopping || session.closed) return;
    clearTimeout(session.timer);
    session.timer = setTimeout(() => remove(key, session), cfg.idleMs);
    session.timer.unref();
  }

  function sendUpstream(session, data) {
    if (stopping || session.closed) return;
    try {
      session.socket.send(data, error => {
        if (error) {
          if (!stopping && !session.closed) log('warn', 'UDP upstream: ' + error.message);
        } else {
          stats.udp_tx++;
        }
      });
    } catch {}
  }

  function scheduleUpstream(session, payload, delay) {
    if (delay > 0) {
      setTimeout(() => sendUpstream(session, payload), delay).unref();
    } else {
      sendUpstream(session, payload);
    }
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
      session = { socket: dgram.createSocket('udp4'), ready: false, closed: false, queue: [], bytes: 0, timer: null };
      sessions.set(key, session);
      session.socket.on('error', error => {
        log('warn', 'UDP upstream: ' + error.message);
        remove(key, session);
      });
      session.socket.on('message', reply => {
        if (stopping || session.closed || sessions.get(key) !== session) return;
        refresh(key, session);
        const replyResult = process('s2c', reply);
        replyResult.payloads.forEach((payload, i) => {
          const go = () => {
            if (stopping || session.closed) return;
            try {
              server.send(payload, remote.port, remote.address, error => {
                if (!error) stats.udp_tx++;
              });
            } catch {}
          };
          const delay = replyResult.delays[i] || 0;
          if (delay > 0) setTimeout(go, delay).unref();
          else go();
        });
      });
      // One upstream socket per client; replies are never broadcast.
      session.socket.connect(cfg.relayUdp, cfg.relayHost, () => {
        if (stopping || session.closed || sessions.get(key) !== session) return;
        session.ready = true;
        for (const item of session.queue) scheduleUpstream(session, item.payload, item.delay);
        session.queue = [];
        session.bytes = 0;
      });
    }
    refresh(key, session);
    result.payloads.forEach((payload, i) => {
      const delay = result.delays[i] || 0;
      if (session.ready) {
        scheduleUpstream(session, payload, delay);
      } else if (session.bytes + payload.length <= 1048576) {
        session.queue.push({ payload: Buffer.from(payload), delay });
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
