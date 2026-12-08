'use strict';
// Unit tests for the packet rule engine (no server needed).
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { createEngine, applyRules, normalizeRule } = require('../Wire/rules');
const { cleanTeaKey, parseHeader, qqTeaDecrypt, qqTeaEncrypt, decryptPacket, reencryptPacket } = require('../Wire/rudp');

let passed = 0;
function check(name, fn) {
  try { fn(); passed++; console.log('PASS', name); }
  catch (error) { console.log('FAIL', name, '->', error.message); process.exitCode = 1; }
}

const hex = value => Buffer.from(value, 'hex');
const asHex = value => Buffer.from(value).toString('hex');

check('normalize: hop le', () => {
  const rule = normalizeRule({ match: 'aa bb', replace: 'cc dd', action: 'replace' }, 0);
  assert.equal(rule.match, 'aabb');
  assert.equal(rule.replace, 'ccdd');
  assert.equal(rule.dir, 'c2s');
  assert.equal(rule.id, 1);
});
check('normalize: tu choi hex le / rong', () => {
  assert.equal(normalizeRule({ match: 'abc' }, 0), null);
  assert.equal(normalizeRule({ match: '' }, 0), null);
  assert.equal(normalizeRule(null, 0), null);
});
check('normalize: replace khac do dai bi tu choi', () => {
  assert.equal(normalizeRule({ match: 'aabb', replace: 'cc' }, 0), null);
});
check('normalize: action la -> replace', () => {
  const rule = normalizeRule({ match: 'aa', replace: 'bb', action: 'xoa' }, 0);
  assert.equal(rule.action, 'replace');
});
check('replace: tat ca vi tri', () => {
  const rules = [normalizeRule({ match: 'aa', replace: 'bb' }, 0)];
  const out = applyRules(rules, 'c2s', hex('aa11aa22'));
  assert.equal(asHex(out.payloads[0]), 'bb11bb22');
});
check('replace: chi vi tri offset', () => {
  const rules = [normalizeRule({ match: 'aa', replace: 'bb', offset: 2 }, 0)];
  assert.equal(asHex(applyRules(rules, 'c2s', hex('aa11aa')).payloads[0]), 'aa11bb');
});
check('offset sai -> khong match', () => {
  const rules = [normalizeRule({ match: 'aa', replace: 'bb', offset: 1 }, 0)];
  const out = applyRules(rules, 'c2s', hex('aa11'));
  assert.equal(out.matched.length, 0);
  assert.equal(asHex(out.payloads[0]), 'aa11');
});
check('drop: khong con payload', () => {
  const rules = [normalizeRule({ match: 'dead', action: 'drop' }, 0)];
  const out = applyRules(rules, 'c2s', hex('00dead00'));
  assert.equal(out.payloads.length, 0);
  assert.deepEqual(out.matched, [1]);
});
check('replay: nhan count lan', () => {
  const rules = [normalizeRule({ match: 'aa', replace: 'bb', action: 'replay', count: 3 }, 0)];
  const out = applyRules(rules, 'c2s', hex('aa01'));
  assert.equal(out.payloads.length, 3);
  for (const payload of out.payloads) assert.equal(asHex(payload), 'bb01');
});
check('dir: rule s2c khong dung cho c2s', () => {
  const rules = [normalizeRule({ match: 'aa', replace: 'bb', dir: 's2c' }, 0)];
  assert.equal(asHex(applyRules(rules, 'c2s', hex('aa')).payloads[0]), 'aa');
  assert.equal(asHex(applyRules(rules, 's2c', hex('aa')).payloads[0]), 'bb');
});
check('enabled=false: bo qua', () => {
  const rules = [normalizeRule({ match: 'aa', replace: 'bb', enabled: false }, 0)];
  assert.equal(asHex(applyRules(rules, 'c2s', hex('aa')).payloads[0]), 'aa');
});
check('mask ?? : byte bat ky', () => {
  const rules = [normalizeRule({ match: 'aa??cc', replace: '112233' }, 0)];
  const out = applyRules(rules, 'c2s', hex('aa55cc'));
  assert.equal(asHex(out.payloads[0]), '112233');
  assert.equal(applyRules(rules, 'c2s', hex('aa55dd')).matched.length, 0);
});
check('mask ?? : chi match hex dung', () => {
  const rules = [normalizeRule({ match: '???e???d', replace: '00000000' }, 0)];
  assert.equal(applyRules(rules, 'c2s', hex('aa0ebb0d')).matched.length, 1);
  assert.equal(applyRules(rules, 'c2s', hex('aa0ebb0e')).matched.length, 0);
  const nibble = [normalizeRule({ match: '?e?d', replace: '0000' }, 0)];
  assert.equal(asHex(applyRules(nibble, 'c2s', hex('5e9d')).payloads[0]), '0000');
  assert.equal(applyRules(nibble, 'c2s', hex('5f9d')).matched.length, 0);
});
check('stop: dung xu ly rule sau', () => {
  const r1 = normalizeRule({ match: 'aa', replace: 'bb', stop: true }, 0);
  const r2 = normalizeRule({ match: 'bb', replace: 'cc' }, 1);
  assert.equal(asHex(applyRules([r1, r2], 'c2s', hex('aa')).payloads[0]), 'bb');
  r1.stop = false;
  assert.equal(asHex(applyRules([r1, r2], 'c2s', hex('aa')).payloads[0]), 'cc');
});
check('feature gate: rule chi chay khi feature ON', () => {
  const rules = [normalizeRule({ match: 'aa', replace: 'bb', feature: 'aimbot' }, 0)];
  const off = applyRules(rules, 'c2s', hex('aa'), () => false);
  assert.equal(asHex(off.payloads[0]), 'aa');
  const on = applyRules(rules, 'c2s', hex('aa'), name => name === 'aimbot');
  assert.equal(asHex(on.payloads[0]), 'bb');
});
check('engine: feature gate noi tu dong', () => {
  const enabled = new Set();
  const engine = createEngine({ isFeatureOn: name => enabled.has(name) });
  engine.add({ match: 'aa', replace: 'bb', feature: 'speed' });
  assert.equal(asHex(engine.apply('c2s', hex('aa')).payloads[0]), 'aa');
  enabled.add('speed');
  assert.equal(asHex(engine.apply('c2s', hex('aa')).payloads[0]), 'bb');
});
check('engine: export/import roundtrip', () => {
  const a = createEngine();
  a.add({ match: 'aa', replace: 'bb', dir: 's2c', feature: 'moco' });
  a.add({ match: 'cc', action: 'drop' });
  const dump = a.exportRules();
  const b = createEngine();
  assert.equal(b.importRules(JSON.parse(dump)), 2);
  const rules = b.list();
  assert.equal(rules[0].match, 'aa');
  assert.equal(rules[0].dir, 's2c');
  assert.equal(rules[0].feature, 'moco');
  assert.equal(rules[1].action, 'drop');
  assert.equal(b.importRules({ nope: 1 }), 0);
});
check('dst: rule chi khop dung dich', () => {
  const rules = [normalizeRule({ match: 'aa', replace: 'bb', dst: '10018' }, 0)];
  assert.equal(asHex(applyRules(rules, 'c2s', hex('aa'), () => true, '148.222.88.13:10018').payloads[0]), 'bb');
  assert.equal(asHex(applyRules(rules, 'c2s', hex('aa'), () => true, '1.2.3.4:443').payloads[0]), 'aa');
});
check('delay: hoan goi, khong doi byte', () => {
  const rules = [normalizeRule({ match: 'aa', action: 'delay', delay_ms: 300 }, 0)];
  const out = applyRules(rules, 'c2s', hex('aa01'));
  assert.equal(out.payloads.length, 1);
  assert.equal(out.delays[0], 300);
  assert.equal(asHex(out.payloads[0]), 'aa01');
});
check('delay: cong don nhieu rule', () => {
  const rules = [normalizeRule({ match: 'aa', action: 'delay', delay_ms: 300 }, 0),
                 normalizeRule({ match: 'aa', action: 'delay', delay_ms: 200 }, 1)];
  assert.equal(applyRules(rules, 'c2s', hex('aa')).delays[0], 500);
});
check('engine: packets loc dir + limit', () => {
  const engine = createEngine({ limit: 10 });
  engine.capture('c2s', Buffer.from([1]));
  engine.capture('s2c', Buffer.from([2]));
  engine.capture('c2s', Buffer.from([3]));
  assert.equal(engine.packets({ dir: 'c2s' }).length, 2);
  assert.equal(engine.packets({ limit: 1 })[0].hex, '03');
});
check('engine: add/remove/reset + luu file', () => {
  const file = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'phantom-rules-')), 'rules.json');
  const engine = createEngine({ rulesFile: file });
  const rule = engine.add({ match: 'aa', replace: 'bb' });
  assert.equal(rule.id, 1);
  assert.equal(engine.list().length, 1);
  assert.equal(JSON.parse(fs.readFileSync(file, 'utf8')).length, 1);
  const again = createEngine({ rulesFile: file });
  assert.equal(again.list().length, 1, 'rule phai duoc nap lai tu file');
  assert.equal(again.remove(1), true);
  assert.equal(again.remove(1), false);
  assert.equal(again.list().length, 0);
  again.add({ match: 'cc', replace: 'dd' });
  assert.deepEqual(again.reset(), []);
  fs.rmSync(path.dirname(file), { recursive: true, force: true });
});
check('engine: capture ring gioi han + clear', () => {
  const engine = createEngine({ limit: 3 });
  for (let i = 0; i < 5; i++) engine.capture('c2s', Buffer.from([i]));
  const packets = engine.packets();
  assert.equal(packets.length, 3);
  assert.equal(packets[2].hex, '04');
  engine.clearPackets();
  assert.equal(engine.packets().length, 0);
});

function buildRudpPacket({ seq = 1, channel = 14, flags = 1, cmd = 0x0012, xor = 0xea, payload = Buffer.alloc(16, 0xaa) } = {}) {
  const buf = Buffer.alloc(10 + payload.length);
  buf[0] = 0x99;
  buf[1] = 0x22;
  buf[2] = ((seq >> 8) & 0xff) ^ xor;
  buf[3] = (seq & 0xff) ^ xor;
  buf[4] = channel ^ xor;
  buf[5] = flags ^ xor;
  buf[6] = (cmd & 0xff) ^ xor;
  buf[7] = ((cmd >> 8) & 0xff) ^ xor;
  buf[8] = (payload.length & 0xff) ^ xor;
  buf[9] = ((payload.length >> 8) & 0xff) ^ xor;
  payload.copy(buf, 10);
  return buf;
}

check('rudp: parseHeader nhan dien 10-byte RUDP va 8-byte CTRL', () => {
  const pkt = buildRudpPacket({ seq: 0x0123, channel: 14, flags: 1, cmd: 0x0315, xor: 0xea, payload: Buffer.alloc(24, 7) });
  const h = parseHeader(pkt);
  assert.ok(h && h.isRudp);
  assert.equal(h.xor, 0xea);
  assert.equal(h.seq, 0x0123);
  assert.equal(h.channel, 14);
  assert.equal(h.cmd, 0x0315);
  assert.equal(h.payloadLen, 24);

  const ctrl = Buffer.from([0x77, 0x11, 0x00 ^ 0x42, 0x00 ^ 0x42, 0x05 ^ 0x42, 0x00 ^ 0x42, 4 ^ 0x42, 0 ^ 0x42, 1, 2, 3, 4]);
  const hc = parseHeader(ctrl);
  assert.ok(hc && !hc.isRudp);
  assert.equal(hc.xor, 0x42);
  assert.equal(hc.cmd, 5);
  assert.equal(parseHeader(Buffer.from([1, 2, 3, 4])), null);
});

check('rudp: QQ-TEA encrypt/decrypt round-trip 0..48 byte', () => {
  const key = cleanTeaKey('00112233445566778899aabbccddeeff');
  assert.equal(key.length, 16);
  for (let n = 0; n <= 48; n++) {
    const plain = Buffer.alloc(n);
    for (let i = 0; i < n; i++) plain[i] = (i * 13 + n) & 0xff;
    const enc = qqTeaEncrypt(plain, key, Buffer.from([0x12, 0x34]));
    assert.equal(enc.length % 8, 0);
    const dec = qqTeaDecrypt(enc, key);
    assert.deepEqual(dec, plain);
  }
  const wrongKey = cleanTeaKey('ffffffffffffffffffffffffffffffff');
  assert.equal(qqTeaDecrypt(qqTeaEncrypt(Buffer.from('test-payload'), key), wrongKey), null);
});

check('rules + rudp: filter rudp_only/rudp_cmd/len + persistence delay_ms', () => {
  const file = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'phantom-rudp-')), 'rules.json');
  const engine = createEngine({ rulesFile: file });
  const r = engine.add({ dir: 's2c', rudp_only: true, rudp_cmd: '0x0315', min_len: 20, max_len: 40, action: 'delay', delay_ms: 400 });
  assert.ok(r);
  assert.equal(r.delayMs, 400);
  const reloaded = createEngine({ rulesFile: file });
  assert.equal(reloaded.list()[0].delayMs, 400);
  assert.equal(reloaded.list()[0].rudpCmd, 0x0315);

  const matchPkt = buildRudpPacket({ cmd: 0x0315, payload: Buffer.alloc(16, 1) });
  const wrongCmd = buildRudpPacket({ cmd: 0x0002, payload: Buffer.alloc(16, 1) });
  assert.equal(reloaded.apply('s2c', matchPkt, '1.2.3.4:10018').delays[0], 400);
  assert.equal(reloaded.apply('s2c', wrongCmd, '1.2.3.4:10018').delays[0], 0);
  assert.equal(reloaded.apply('s2c', Buffer.alloc(26, 0xaa), '1.2.3.4:443').delays[0], 0);
  fs.rmSync(path.dirname(file), { recursive: true, force: true });
});

check('rules + rudp: decrypted QQ-TEA rewrite & packet capture stats', () => {
  const keyHex = '00112233445566778899aabbccddeeff';
  const engine = createEngine({ teaKey: keyHex });
  const plain = hex('11223344aabbccdd');
  const encPayload = qqTeaEncrypt(plain, cleanTeaKey(keyHex));
  const wire = buildRudpPacket({ seq: 5, cmd: 0x0101, payload: encPayload });

  engine.add({ dir: 'c2s', rudp_only: true, decrypted: true, match: 'aabb', replace: 'eeff' });
  const out = engine.apply('c2s', wire, '148.222.88.13:10018');
  assert.deepEqual(out.matched, [1]);
  assert.equal(out.payloads[0].length, wire.length);
  const decAfter = decryptPacket(out.payloads[0], cleanTeaKey(keyHex));
  assert.ok(decAfter);
  assert.equal(asHex(decAfter.plain), '11223344eeffccdd');

  engine.capture('c2s', buildRudpPacket({ seq: 1, cmd: 0x0101, payload: encPayload }), { dst: '148.222.88.13:10018' });
  engine.capture('c2s', buildRudpPacket({ seq: 4, cmd: 0x0101, payload: encPayload }), { dst: '148.222.88.13:10018' });
  const stats = engine.rudpStats();
  assert.equal(stats.teaKey.configured, true);
  assert.equal(stats.endpoints[0].seqGaps, 2);
  assert.equal(engine.packets({ rudp: true, dst: '10018' }).length, 2);
});
check('rules + rudp: opcode explorer aggregates per cmd and labels persist', () => {
  const file = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'phantom-cmds-')), 'rules.json');
  const engine = createEngine({ rulesFile: file });
  engine.capture('s2c', buildRudpPacket({ seq: 1, cmd: 0x0315, payload: Buffer.alloc(16, 1) }), { dst: '1.2.3.4:10018' });
  engine.capture('s2c', buildRudpPacket({ seq: 2, cmd: 0x0315, payload: Buffer.alloc(24, 1) }), { dst: '1.2.3.4:10018' });
  engine.capture('c2s', buildRudpPacket({ seq: 3, cmd: 0x0201, payload: Buffer.alloc(12, 1) }), { dst: '1.2.3.4:10018' });
  const data = engine.rudpMessages();
  assert.equal(data.messages.length, 2);
  const top = data.messages[0];
  assert.equal(top.cmd, 0x0315);
  assert.equal(top.hex, '0x0315');
  assert.equal(top.count, 2);
  assert.equal(top.s2c, 2);
  assert.equal(top.minLen, 16);
  assert.equal(top.maxLen, 24);
  assert.equal(engine.packets({ cmd: '0x0201' }).length, 1);
  assert.equal(engine.packets({ cmd: '0x0315' }).length, 2);
  assert.ok(engine.setRudpLabel(0x0315, 'BAN'));
  assert.equal(engine.setRudpLabel(-1, 'x'), null);
  const reloaded = createEngine({ rulesFile: file });
  assert.equal(reloaded.rudpMessages().labels[0x0315], 'BAN');
  engine.clearPackets();
  assert.equal(engine.rudpMessages().messages.length, 0);
  assert.equal(engine.rudpMessages().labels[0x0315], 'BAN');
  fs.rmSync(path.dirname(file), { recursive: true, force: true });
});
console.log(`\n${passed} semakan lulus`);
