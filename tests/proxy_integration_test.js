'use strict';
/**
 * Integration tests for fixed proxy security & socket safety paths:
 *   1. /api/v1/rules/export, /api/v1/rudp/status, /api/v1/rudp/key enforce API_SECRET.
 *   2. SOCKS5 CONNECT processes initial payload piggybacked on CONNECT request.
 *   3. Closing UDP/TCP relays while delayed writes are still pending does not crash.
 */
const assert = require('node:assert/strict');
const dgram = require('node:dgram');
const http = require('node:http');
const net = require('node:net');
const path = require('node:path');
const { createFeatures } = require('../Features/store');
const { createEngine } = require('../Wire/rules');
const { createRouter } = require('../Api/router');
const { createUdpRelay } = require('../Wire/udp');
const { createSocksServer } = require('../Wire/socks');

function httpReq(port, route, { method = 'GET', headers = {}, body = null } = {}) {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: '127.0.0.1', port, path: route, method, headers }, res => {
      const chunks = [];
      res.on('data', c => chunks.push(c));
      res.on('end', () => resolve({ status: res.statusCode, text: Buffer.concat(chunks).toString('utf8') }));
    });
    req.on('error', reject);
    if (body) req.write(body);
    req.end();
  });
}

async function testApiAuth() {
  const cfg = {
    root: path.resolve(__dirname, '..'),
    secret: 'test-secret-xyz',
    shareToken: 'share-test-123',
    relayHost: '127.0.0.1',
    relayUdp: 10001,
    relayTcp: 10002,
    happPath: path.resolve(__dirname, '../Server/happ.json'),
  };
  const features = createFeatures();
  const engine = createEngine({ profiles: { aimfreeze: [{ dir: 's2c', rudp_only: true, action: 'delay', delay_ms: 400 }] } });
  const stats = { udp_rx: 0, udp_tx: 0, tcp_rx: 0, tcp_tx: 0, http_req: 0, start: Date.now() };
  const router = createRouter(cfg, features, stats, () => 0, () => {}, engine);
  const srv = http.createServer(router.handle);
  await new Promise(r => srv.listen(0, '127.0.0.1', r));
  const port = srv.address().port;

  try {
    for (const ep of ['/api/v1/rules/export', '/api/v1/rudp/status', '/api/v1/profiles', '/api/v1/packets']) {
      const res = await httpReq(port, ep);
      assert.equal(res.status, 401, ep + ' must require auth');
    }
    const noAuthPost = await httpReq(port, '/api/v1/rudp/key', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ key: '00112233445566778899aabbccddeeff' }),
    });
    assert.equal(noAuthPost.status, 401);

    const authHeaders = { 'X-Api-Key': 'test-secret-xyz', 'Content-Type': 'application/json' };
    const setKey = await httpReq(port, '/api/v1/rudp/key', {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({ key: '00112233445566778899aabbccddeeff' }),
    });
    assert.equal(setKey.status, 200);
    assert.equal(JSON.parse(setKey.text).configured, true);

    const badKey = await httpReq(port, '/api/v1/rudp/key', {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({ key: 'short' }),
    });
    assert.equal(badKey.status, 400);

    const exp = await httpReq(port, '/api/v1/rules/export', { headers: { 'X-Api-Key': 'test-secret-xyz' } });
    assert.equal(exp.status, 200);

    // read-only share links: ?share=<SHARE_TOKEN> on GET endpoints only
    const sharePkt = await httpReq(port, '/api/v1/packets?share=share-test-123');
    assert.equal(sharePkt.status, 200, 'share token must open packets');
    const shareMsg = await httpReq(port, '/api/v1/rudp/messages?share=share-test-123');
    assert.equal(shareMsg.status, 200, 'share token must open rudp messages');
    const badShare = await httpReq(port, '/api/v1/packets?share=wrong-token');
    assert.equal(badShare.status, 401);
    const sharePost = await httpReq(port, '/api/v1/rules?share=share-test-123', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ dir: 's2c', action: 'drop' }),
    });
    assert.equal(sharePost.status, 401, 'share token must stay read-only');
    console.log('PASS api: auth on rules/export + rudp/key + rudp/status + read-only share');
  } finally {
    router.close();
    await new Promise(r => srv.close(r));
  }
}

async function testSocksInitialPayloadAndDelayedClose() {
  const echoTcp = net.createServer(sock => sock.pipe(sock));
  await new Promise(r => echoTcp.listen(0, '127.0.0.1', r));
  const echoTcpPort = echoTcp.address().port;

  const echoUdp = dgram.createSocket('udp4');
  echoUdp.on('message', (msg, rinfo) => echoUdp.send(msg, rinfo.port, rinfo.address));
  await new Promise(r => echoUdp.bind(0, '127.0.0.1', r));
  const echoUdpPort = echoUdp.address().port;

  // Bind ephemeral SOCKS ports cleanly
  const tmpSock = net.createServer();
  await new Promise(r => tmpSock.listen(0, '127.0.0.1', r));
  const socksPort = tmpSock.address().port;
  await new Promise(r => tmpSock.close(r));

  const engine = createEngine();
  engine.add({ dir: 'c2s', match: '4142', replace: '7879' });
  engine.add({ dir: 'c2s', match: 'deadbeef', action: 'delay', delay_ms: 400 });

  const stats = { udp_rx: 0, udp_tx: 0, tcp_rx: 0, tcp_tx: 0 };
  const cfg = { socksHost: '127.0.0.1', socksPort, relayHost: '127.0.0.1', relayUdp: echoUdpPort, relayTcp: echoTcpPort, idleMs: 200, maxSessions: 16 };
  const socks = createSocksServer(cfg, stats, () => {}, engine);
  await socks.start();

  const udpRelay = createUdpRelay(cfg, stats, () => {}, engine);
  await new Promise(r => udpRelay.server.bind(0, '127.0.0.1', r));
  const udpRelayPort = udpRelay.server.address().port;

  try {
    // Send greeting + CONNECT + initial payload in ONE TCP segment (must not bypass rules!)
    const client = net.createConnection({ host: '127.0.0.1', port: socksPort });
    const req = Buffer.concat([
      Buffer.from([5, 1, 0]),
      Buffer.from([5, 1, 0, 1, 127, 0, 0, 1, (echoTcpPort >> 8) & 0xff, echoTcpPort & 0xff]),
      Buffer.from('41424344', 'hex'),
    ]);
    await new Promise(r => client.once('connect', r));
    client.write(req);

    const received = await new Promise((resolve, reject) => {
      let buf = Buffer.alloc(0);
      const timer = setTimeout(() => reject(new Error('timeout reading SOCKS pipelined response: ' + buf.toString('hex'))), 3000);
      client.on('data', chunk => {
        buf = Buffer.concat([buf, chunk]);
        if (buf.length >= 2 + 10 + 4) {
          clearTimeout(timer);
          resolve(buf);
        }
      });
    });
    assert.equal(received.subarray(0, 2).toString('hex'), '0500');
    assert.equal(received.subarray(2, 4).toString('hex'), '0500');
    assert.equal(received.subarray(12).toString('hex'), '78794344');
    assert.equal(stats.tcp_rx, 4);
    client.destroy();

    // Schedule delayed UDP packet, then close relay IMMEDIATELY before 400ms timer fires
    const udpClient = dgram.createSocket('udp4');
    udpClient.send(Buffer.from('deadbeef0102', 'hex'), udpRelayPort, '127.0.0.1');
    await new Promise(r => setTimeout(r, 30));
    udpRelay.close();
    socks.close();
    await new Promise(r => setTimeout(r, 450));
    udpClient.close();
    console.log('PASS socks+udp: pipelined CONNECT initial bytes obey rules + delayed close is crash-free');
  } finally {
    await new Promise(r => echoTcp.close(r));
    echoUdp.close();
  }
}

(async () => {
  await testApiAuth();
  await testSocksInitialPayloadAndDelayedClose();
})();
