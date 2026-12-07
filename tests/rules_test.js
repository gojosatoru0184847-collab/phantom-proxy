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
