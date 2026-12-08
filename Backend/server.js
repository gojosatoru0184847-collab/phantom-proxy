'use strict';
const fs = require('node:fs');
const path = require('node:path');
const http = require('node:http');
const { config } = require('../Server/config');
const { createFeatures } = require('../Features/store');
const { createUdpRelay } = require('../Wire/udp');
const { createTcpRelay } = require('../Wire/tcp');
const { createEngine } = require('../Wire/rules');
const { createSocksServer } = require('../Wire/socks');
const { createRouter } = require('../Api/router');

function main() {
  const cfg = config();
  const features = createFeatures();
  const levels = { debug: 0, info: 1, warn: 2, error: 3 };
  const threshold = levels[cfg.logLevel] ?? 1;
  const log = (level, message) => {
    if ((levels[level] ?? 0) >= threshold)
      process.stderr.write('[' + new Date().toISOString() + '] [' + level + '] ' + message + '\n');
  };
  for (const file of ['Frontend/index.html', 'Frontend/style.css', 'Dashboard/app.js',
    'Frontend/share.html', 'Dashboard/share.js',
    'Login/browser.js', 'Api/openapi.json', ...features.names.map(name => 'Udp/udp_' + name + '.txt')]) {
    if (!fs.existsSync(path.join(cfg.root, file))) throw new Error('Fail diperlukan: ' + file);
  }
  const stats = { udp_rx: 0, udp_tx: 0, tcp_rx: 0, tcp_tx: 0, udp_drop: 0, tcp_drop: 0, udp_mutated: 0, tcp_mutated: 0, socks_drop: 0, socks_mutated: 0, http_req: 0, start: Date.now() };
  const profilesPath = path.join(cfg.root, 'Features', 'profiles.json');
  let profiles = {};
  try { profiles = JSON.parse(fs.readFileSync(profilesPath, 'utf8')); } catch { profiles = {}; }
  const engine = createEngine({
    limit: cfg.captureLimit,
    rulesFile: cfg.rulesFile,
    teaKey: cfg.teaKey,
    log,
    profiles,
    isFeatureOn: name => features.snapshot()[name] === true,
  });
  const udp = createUdpRelay(cfg, stats, log, engine);
  const tcp = createTcpRelay(cfg, stats, log, engine);
  const socks = createSocksServer(cfg, stats, log, engine);
  const router = createRouter(cfg, features, stats, () => udp.count() + tcp.count() + socks.count(), log, engine);
  const api = http.createServer(router.handle);
  api.headersTimeout = 10000;
  api.requestTimeout = 15000;
  let stopping = false;
  function shutdown(signal, exitCode = 0) {
    if (stopping) return;
    stopping = true;
    process.exitCode = exitCode;
    log('info', signal + ' — shutting down');
    router.close();
    udp.close();
    tcp.close();
    socks.close();
    try { api.close(); api.closeAllConnections(); } catch {}
    setTimeout(() => process.exit(exitCode), 1500).unref();
  }
  for (const [label, server] of [['HTTP', api], ['UDP', udp.server], ['TCP', tcp.server], ['SOCKS', socks.server], ['SOCKS-UDP', socks.udp]])
    server.on('error', error => { log('error', label + ': ' + error.message); shutdown('startup_error', 1); });
  process.on('SIGTERM', () => shutdown('SIGTERM'));
  process.on('SIGINT', () => shutdown('SIGINT'));
  api.listen(cfg.httpPort, cfg.host, () => log('info', 'HTTP http://' + cfg.host + ':' + cfg.httpPort));
  udp.server.bind(cfg.udpPort, cfg.host, () => log('info', 'UDP :' + cfg.udpPort + ' -> ' + cfg.relayHost + ':' + cfg.relayUdp));
  tcp.server.listen(cfg.tcpPort, cfg.host, () => log('info', 'TCP :' + cfg.tcpPort + ' -> ' + cfg.relayHost + ':' + cfg.relayTcp));
  socks.start()
    .then(() => log('info', 'SOCKS5 :' + cfg.socksPort + ' (CONNECT + UDP ASSOCIATE)'))
    .catch(error => { log('error', 'SOCKS: ' + error.message); shutdown('startup_error', 1); });
}
try { main(); }
catch (error) { process.stderr.write('Startup error: ' + error.message + '\n'); process.exitCode = 1; }
