'use strict';
// Packet rule engine: match bytes in relayed traffic and drop / replace / replay.
// Rules never change payload length for replace/replay, so game framing survives.
const fs = require('node:fs');

const ACTIONS = ['drop', 'replace', 'replay'];
const DIRECTIONS = ['c2s', 's2c', 'both'];

function cleanHex(value) {
  return typeof value === 'string' ? value.replace(/[^0-9a-f]/gi, '').toLowerCase() : '';
}

function normalizeRule(raw, index) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const match = cleanHex(raw.match);
  if (!match || match.length % 2) return null;
  const action = ACTIONS.includes(raw.action) ? raw.action : 'replace';
  const replace = cleanHex(raw.replace);
  if (action !== 'drop' && (!replace || replace.length % 2 || replace.length !== match.length)) return null;
  const count = Math.max(1, Math.min(5, Number(raw.count) || 1));
  return {
    id: Number.isInteger(raw.id) && raw.id > 0 ? raw.id : index + 1,
    dir: DIRECTIONS.includes(raw.dir) ? raw.dir : 'c2s',
    match,
    offset: Number.isInteger(raw.offset) && raw.offset >= 0 ? raw.offset : null,
    action,
    replace: action === 'drop' ? '' : replace,
    count: action === 'replay' ? count : 1,
    enabled: raw.enabled !== false,
  };
}

function loadRules(file) {
  try {
    const data = JSON.parse(fs.readFileSync(file, 'utf8'));
    if (!Array.isArray(data)) return [];
    return data.map(normalizeRule).filter(Boolean);
  } catch {
    return [];
  }
}

function saveRules(file, rules) {
  fs.writeFileSync(file, JSON.stringify(rules, null, 2) + '\n');
}

function locate(buf, needle, offset) {
  const found = buf.indexOf(needle, offset || 0);
  if (found < 0) return -1;
  if (offset != null && found !== offset) return -1;
  return found;
}

function applyRules(rules, dir, payload) {
  let current = payload;
  const extra = [];
  const matched = [];
  for (const rule of rules) {
    if (!rule.enabled || (rule.dir !== 'both' && rule.dir !== dir)) continue;
    const needle = Buffer.from(rule.match, 'hex');
    let index = locate(current, needle, rule.offset);
    if (index < 0) continue;
    matched.push(rule.id);
    if (rule.action === 'drop') return { payloads: [], matched };
    const replacement = Buffer.from(rule.replace, 'hex');
    const out = Buffer.from(current);
    while (index >= 0) {
      replacement.copy(out, index);
      if (rule.offset != null) break;
      index = out.indexOf(needle, index + needle.length);
    }
    current = out;
    if (rule.action === 'replay') {
      for (let n = 1; n < rule.count; n++) extra.push(Buffer.from(current));
    }
  }
  return { payloads: [current, ...extra], matched };
}

function createEngine({ limit = 200, rulesFile = null, log = () => {} } = {}) {
  let rules = rulesFile ? loadRules(rulesFile) : [];
  let nextId = rules.reduce((max, rule) => Math.max(max, rule.id), 0) + 1;
  const packets = [];
  const hits = new Map();

  function persist() {
    if (!rulesFile) return;
    try {
      saveRules(rulesFile, rules);
    } catch (error) {
      log('warn', 'rules save: ' + error.message);
    }
  }

  function capture(dir, data, meta = {}) {
    const hex = data.length > 256 ? data.subarray(0, 256).toString('hex') + '...' : data.toString('hex');
    packets.push({ at: Date.now(), dir, len: data.length, hex, ...meta });
    while (packets.length > limit) packets.shift();
  }

  return {
    list: () => rules.map(rule => ({ ...rule, hits: hits.get(rule.id) || 0 })),
    add(raw) {
      const rule = normalizeRule({ ...raw, id: nextId }, rules.length);
      if (!rule) return null;
      nextId += 1;
      rules.push(rule);
      persist();
      return { ...rule, hits: 0 };
    },
    remove(id) {
      const index = rules.findIndex(rule => rule.id === Number(id));
      if (index < 0) return false;
      rules.splice(index, 1);
      hits.delete(Number(id));
      persist();
      return true;
    },
    setEnabled(id, enabled) {
      const rule = rules.find(item => item.id === Number(id));
      if (!rule || typeof enabled !== 'boolean') return false;
      rule.enabled = enabled;
      persist();
      return true;
    },
    reset() {
      rules = [];
      hits.clear();
      persist();
      return [];
    },
    apply(dir, payload) {
      const result = applyRules(rules, dir, payload);
      for (const id of result.matched) hits.set(id, (hits.get(id) || 0) + 1);
      return result;
    },
    capture,
    packets: () => packets.map(packet => ({ ...packet })),
    clearPackets() {
      packets.length = 0;
    },
  };
}

module.exports = { createEngine, applyRules, normalizeRule, loadRules, saveRules };
