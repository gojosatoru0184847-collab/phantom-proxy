'use strict';
const fs = require('node:fs');
const path = require('node:path');
const ROOT = path.resolve(__dirname, '..');

// Baca .env tanpa melaksanakan arahan shell; environment sedia ada diutamakan.
function loadEnv() {
  const filename = path.join(ROOT, '.env');
  if (!fs.existsSync(filename)) return;
  for (const line of fs.readFileSync(filename, 'utf8').split(/\r?\n/)) {
    const match = line.match(/^\s*([A-Z][A-Z0-9_]*)\s*=\s*(.*?)\s*$/);
    if (!match || Object.hasOwn(process.env, match[1])) continue;
    let value = match[2];
    if ((value.startsWith('"') && value.endsWith('"')) ||
        (value.startsWith("'") && value.endsWith("'"))) value = value.slice(1, -1);
    process.env[match[1]] = value;
  }
}

function integer(name, fallback, maximum = 65535) {
  const raw = process.env[name] ?? String(fallback);
  const value = Number(raw);
  if (!/^\d+$/.test(raw) || !Number.isSafeInteger(value) || value < 1 || value > maximum)
    throw new Error(name + ' mesti integer antara 1 dan ' + maximum);
  return value;
}

function config() {
  loadEnv();
  const result = {
    root: ROOT,
    host: process.env.BIND_HOST || '0.0.0.0',
    httpPort: integer('HTTP_PORT', 8080),
    udpPort: integer('UDP_PORT', 9001),
    tcpPort: integer('TCP_PORT', 9002),
    relayHost: process.env.RELAY_HOST || '127.0.0.1',
    relayUdp: integer('RELAY_UDP', 10001),
    relayTcp: integer('RELAY_TCP', 10002),
    secret: process.env.API_SECRET || '',
    logLevel: process.env.LOG_LEVEL || 'info',
    idleMs: integer('IDLE_TIMEOUT_MS', 30000, 3600000),
    maxSessions: integer('MAX_SESSIONS', 512, 10000),
    happPath: path.resolve(ROOT, process.env.HAPP_CONFIG || 'Server/happ.json'),
    rulesFile: path.resolve(ROOT, process.env.RULES_FILE || 'Server/rules.json'),
    socksPort: integer('SOCKS_PORT', 9101),
    socksHost: process.env.SOCKS_BIND || '127.0.0.1',
    captureLimit: integer('CAPTURE_LIMIT', 200, 20000),
    teaKey: (process.env.TEA_KEY || '').trim(),
    shareToken: (process.env.SHARE_TOKEN || '').trim(),
  };
  if (result.httpPort === result.tcpPort)
    throw new Error('HTTP_PORT dan TCP_PORT mesti berbeza');
  return result;
}
module.exports = { config };
