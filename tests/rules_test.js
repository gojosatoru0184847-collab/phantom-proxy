'use strict';
// Unit tests for the packet rule engine (no server needed).
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { createEngine, applyRules, normalizeRule } = require('../Wire/rules');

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
  const rules = [normalizeRule({ match: '?e?d', replace: '00000000' }, 0)];
  assert.equal(applyRules(rules, 'c2s', hex('aa0ebb0d')).matched.length, 1);
  assert.equal(applyRules(rules, 'c2s', hex('aa0ebb0e')).matched.length, 0);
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
console.log(`\n${passed} semakan lulus`);
