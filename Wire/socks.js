'use strict';
// SOCKS5 front for the relay: TCP CONNECT and UDP ASSOCIATE.
// Xray (or any client) points here, Phantom applies the rules and forwards to
// the real destination - so the original destination is preserved per packet.
const dgram = require('node:dgram');
const net = require('node:net');

const REPLY = { ok: 0, fail: 1, notAllowed: 2, unreachable: 4, refused: 5, ttl: 6, unsupported: 7, atyp: 8 };

function parseAddress(buf, offset, atyp) {
  if (atyp === 1) {
    if (offset + 4 + 2 > buf.length) return null;
    return { host: buf.subarray(offset, offset + 4).join('.'), port: buf.readUInt16BE(offset + 4), size: 6 };
  }
  if (atyp === 3) {
    const size = buf[offset];
    if (offset + 1 + size + 2 > buf.length) return null;
    return { host: buf.subarray(offset + 1, offset + 1 + size).toString('utf8'), port: buf.readUInt16BE(offset + 1 + size), size: size + 3 };
  }
  if (atyp === 4) {
    if (offset + 16 + 2 > buf.length) return null;
    const parts = [];
    for (let i = 0; i < 16; i += 2) parts.push(buf.readUInt16BE(offset + i).toString(16));
    return { host: parts.join(':'), port: buf.readUInt16BE(offset + 16), size: 18 };
  }
  return null;
}

function addressBytes(host, port) {
  if (net.isIPv4(host)) {
    const head = Buffer.from([1, ...host.split('.').map(Number)]);
    const tail = Buffer.alloc(2);
    tail.writeUInt16BE(port);
    return Buffer.concat([head, tail]);
  }
  if (net.isIPv6(host)) {
    const head = Buffer.alloc(17);
    head[0] = 4;
    const full = host.split(':');
    const groups = full.length === 8 ? full : [...full.slice(0, -1), ...Array(8 - full.length + 1).fill('0'), full[full.length - 1]];
    groups.forEach((g, i) => head.writeUInt16BE(parseInt(g || '0', 16), 1 + i * 2));
    const tail = Buffer.alloc(2);
    tail.writeUInt16BE(port);
    return Buffer.concat([head, tail]);
  }
  const name = Buffer.from(String(host).slice(0, 255));
  const head = Buffer.from([3, name.length]);
  const tail = Buffer.alloc(2);
  tail.writeUInt16BE(port);
  return Buffer.concat([head, name, tail]);
}

function createSocksServer(cfg, stats, log, engine) {
  const port = cfg.socksPort;
  const host = cfg.socksHost;
  const udpSessions = new Map(); // "clientIp:clientPort|dest" -> { socket, timer }
  const udp = dgram.createSocket('udp4');
  const control = new Set();

  function process(dir, data, meta) {
    if (!engine) return { payloads: [data], delays: [0] };
    const result = engine.apply(dir, data, meta && meta.dst ? meta.dst : '');
    engine.capture(dir, data, { proto: 'socks', ...meta, matched: result.matched });
    if (result.matched.length) stats.socks_mutated = (stats.socks_mutated || 0) + 1;
    if (!result.payloads.length) stats.socks_drop = (stats.socks_drop || 0) + 1;
    return result;
  }
  function writeAll(sock, result) {
    result.payloads.forEach((payload, i) => {
      const delay = result.delays[i] || 0;
      if (delay > 0) setTimeout(() => sock.write(payload), delay).unref();
      else sock.write(payload);
    });
  }

  // ---- UDP ASSOCIATE data plane ----
  udp.on('message', (msg, remote) => {
    if (msg.length < 10 || msg[0] !== 0 || msg[1] !== 0) return;
    const frag = msg[2];
    const dest = parseAddress(msg, 4, msg[3]);
    if (!dest || frag !== 0) return;
    const payload = msg.subarray(4 + dest.size);
    stats.udp_rx += payload.length;
    const key = remote.address + ':' + remote.port + '|' + dest.host + ':' + dest.port;
    let session = udpSessions.get(key);
    if (!session) {
      const socket = dgram.createSocket('udp4');
      session = { socket, ready: false, queue: [], timer: null };
      udpSessions.set(key, session);
      socket.on('message', reply => {
        const replyResult = process('s2c', reply, { dst: dest.host + ':' + dest.port });
        replyResult.payloads.forEach((out, i) => {
          const packet = Buffer.concat([Buffer.from([0, 0, 0]), addressBytes(dest.host, dest.port), out]);
          const send = () => udp.send(packet, remote.port, remote.address, error => { if (!error) stats.udp_tx++; });
          const delay = replyResult.delays[i] || 0;
          if (delay > 0) setTimeout(send, delay).unref();
          else send();
        });
      });
      socket.on('error', error => {
        log('warn', 'SOCKS UDP upstream: ' + error.message);
        clearTimeout(session.timer);
        udpSessions.delete(key);
        try { socket.close(); } catch {}
      });
      socket.connect(dest.port, dest.host, () => {
        session.ready = true;
        for (const payload of session.queue) session.socket.send(payload, error => { if (!error) stats.udp_tx++; });
        session.queue = [];
      });
    }
    clearTimeout(session.timer);
    session.timer = setTimeout(() => {
      udpSessions.delete(key);
      try { session.socket.close(); } catch {}
    }, cfg.idleMs);
    session.timer.unref();
    const result = process('c2s', payload, { dst: dest.host + ':' + dest.port });
    result.payloads.forEach((out, i) => {
      const delay = result.delays[i] || 0;
      if (session.ready) {
        const send = () => session.socket.send(out, error => { if (!error) stats.udp_tx++; });
        if (delay > 0) setTimeout(send, delay).unref();
        else send();
      } else session.queue.push(Buffer.from(out));
    });
  });

  // ---- TCP: handshake, CONNECT, UDP ASSOCIATE control ----
  const server = net.createServer({ allowHalfOpen: true }, client => {
    control.add(client);
    let phase = 'greeting';
    let pending = Buffer.alloc(0);

    function reply(code, bindHost = '0.0.0.0', bindPort = 0) {
      const head = Buffer.from([5, code, 0]);
      client.write(Buffer.concat([head, addressBytes(bindHost, bindPort)]));
    }

    function onData(chunk) {
      pending = Buffer.concat([pending, chunk]);
      if (phase === 'greeting') {
        if (pending.length < 2) return;
        const need = 2 + pending[1];
        if (pending.length < need) return;
        if (pending[0] !== 5) return client.destroy();
        pending = pending.subarray(need);
        client.write(Buffer.from([5, 0]));
        phase = 'request';
      }
      if (phase === 'request') {
        if (pending.length < 4) return;
        const cmd = pending[1];
        const dest = parseAddress(pending, 4, pending[3]);
        if (!dest) return;
        if (pending.length < 4 + dest.size) return;
        pending = pending.subarray(4 + dest.size);
        if (cmd === 3) {
          reply(REPLY.ok, '127.0.0.1', port);
          phase = 'udp';
          client.off('data', onData);
          return;
        }
        if (cmd !== 1) return reply(REPLY.unsupported), client.end();
        phase = 'connect';
        client.off('data', onData);
        const upstream = net.createConnection({ host: dest.host, port: dest.port, allowHalfOpen: true });
        upstream.on('connect', () => {
          reply(REPLY.ok, '0.0.0.0', 0);
          client.on('data', data => {
            stats.tcp_rx += data.length;
            writeAll(upstream, process('c2s', data, { dst: dest.host + ':' + dest.port }));
          });
          upstream.on('data', data => {
            stats.tcp_tx += data.length;
            writeAll(client, process('s2c', data, { dst: dest.host + ':' + dest.port }));
          });
          client.on('end', () => upstream.end());
          upstream.on('end', () => client.end());
          if (pending.length) upstream.write(pending);
        });
        upstream.on('error', () => { reply(REPLY.refused); client.destroy(); });
        client.on('error', () => upstream.destroy());
        upstream.on('close', () => client.destroy());
        client.on('close', () => upstream.destroy());
      }
    }
    client.on('data', onData);
    client.on('error', () => {});
    client.on('close', () => { control.delete(client); });
  });

  return {
    server,
    udp,
    count: () => control.size + udpSessions.size,
    start() {
      return new Promise((resolve, reject) => {
        server.once('error', reject);
        udp.once('error', reject);
        server.listen(port, host, () => {
          udp.bind(port, host, () => {
            server.off('error', reject);
            udp.off('error', reject);
            resolve();
          });
        });
      });
    },
    close() {
      for (const [key, session] of udpSessions) {
        clearTimeout(session.timer);
        try { session.socket.close(); } catch {}
        udpSessions.delete(key);
      }
      for (const client of control) client.destroy();
      try { server.close(); } catch {}
      try { udp.close(); } catch {}
    },
  };
}

module.exports = { createSocksServer, parseAddress, addressBytes };
