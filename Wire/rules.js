'use strict';
// Packet rule engine: match bytes in relayed traffic and drop / replace / replay.
// Rules never change payload length for replace/replay, so game framing survives.
const fs = require('node:fs');

const ACTIONS = ['drop', 'replace', 'replay', 'delay'];
const DIRECTIONS = ['c2s', 's2c', 'both'];

function cleanHex(value) {
  return typeof value === 'string' ? value.replace(/[^0-9a-f]/gi, '').toLowerCase() : '';
}

// Match pattern: hex bytes, '??' = byte bat ky (wildcard).
function cleanPattern(value) {
  if (typeof value !== 'string') return '';
  const pattern = value.replace(/[^0-9a-f?]/gi, '').toLowerCase();
  if (!pattern || pattern.length % 2 || /^\?+$/.test(pattern)) return '';
  return pattern.replace(/\?/g, '?');
}

function normalizeRule(raw, index) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const match = cleanPattern(raw.match);
  const dst = typeof raw.dst === 'string' ? raw.dst.trim().slice(0, 60) : '';
  if (!match && !dst) return null;
  const action = ACTIONS.includes(raw.action) ? raw.action : 'replace';
  const replace = cleanHex(raw.replace);
  if (action === 'replace' && (!match || !replace || replace.length % 2 || replace.length !== match.length)) return null;
  if (action === 'replay' && match && (!replace || replace.length % 2 || replace.length !== match.length)) return null;
  const count = Math.max(1, Math.min(5, Number(raw.count) || 1));
  return {
    id: Number.isInteger(raw.id) && raw.id > 0 ? raw.id : index + 1,
    dir: DIRECTIONS.includes(raw.dir) ? raw.dir : 'c2s',
    match,
    offset: Number.isInteger(raw.offset) && raw.offset >= 0 ? raw.offset : null,
    action,
    replace: action === 'drop' || action === 'delay' ? '' : replace,
    count: action === 'replay' ? count : 1,
    delayMs: action === 'delay' ? Math.max(1, Math.min(2000, Number(raw.delay_ms) || 100)) : 0,
    stop: raw.stop === true,
    feature: typeof raw.feature === 'string' && raw.feature ? raw.feature.slice(0, 40) : null,
    dst,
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

function matchAt(buf, pattern, index) {
  if (index + pattern.length / 2 > buf.length) return false;
  for (let i = 0; i < pattern.length; i += 2) {
    const pair = pattern.slice(i, i + 2);
    if (pair === '??') continue;
    if (buf[index + i / 2] !== parseInt(pair, 16)) return false;
  }
  return true;
}

function locate(buf, pattern, offset) {
  const size = pattern.length / 2;
  if (offset != null) return matchAt(buf, pattern, offset) ? offset : -1;
  for (let i = 0; i + size <= buf.length; i++) {
    if (matchAt(buf, pattern, i)) return i;
  }
  return -1;
}

function applyRules(rules, dir, payload, isFeatureOn = () => true, dst = '') {
  let current = payload;
  const extra = [];
  const delays = [0];
  const matched = [];
  for (const rule of rules) {
    if (!rule.enabled || (rule.dir !== 'both' && rule.dir !== dir)) continue;
    if (rule.feature && !isFeatureOn(rule.feature)) continue;
    if (rule.dst && !dst.includes(rule.dst)) continue;
    const size = rule.match.length / 2;
    // collect positions on the buffer as it is now, then patch them all
    const positions = [];
    if (!rule.match) {
      positions.push(0); // dst-only rule: match every packet of that destination
    } else {
      let index = locate(current, rule.match, rule.offset);
      while (index >= 0) {
        positions.push(index);
        if (rule.offset != null) break;
        index = locate(current, rule.match, index + size);
      }
    }
    if (!positions.length) continue;
    matched.push(rule.id);
    if (rule.action === 'drop') return { payloads: [], delays: [], matched };
    if (rule.action === 'delay') {
      delays[0] += rule.delayMs;
      if (rule.stop) break;
      continue;
    }
    if (rule.action === 'replace' || rule.action === 'replay') {
      const replacement = Buffer.from(rule.replace, 'hex');
      const out = Buffer.from(current);
      for (const pos of positions) replacement.copy(out, pos);
      current = out;
    }
    if (rule.action === 'replay') {
      for (let n = 1; n < rule.count; n++) {
        extra.push(Buffer.from(current));
        delays.push(0);
      }
    }
    if (rule.stop) break;
  }
  return { payloads: [current, ...extra], delays, matched };
}

function createEngine({ limit = 200, rulesFile = null, log = () => {}, isFeatureOn = () => true, profiles = {} } = {}) {
  let rules = rulesFile ? loadRules(rulesFile) : [];
  // Profile mac dinh theo feature: chi chay khi feature tuong ung BAT.
  const profileRules = [];
  let profileId = 900001;
  for (const [feature, list] of Object.entries(profiles)) {
    if (!Array.isArray(list)) continue;
    for (const raw of list) {
      const rule = normalizeRule({ ...raw, id: profileId++, feature }, profileRules.length);
      if (rule) profileRules.push(rule);
    }
  }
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
    profiles: () => profileRules.map(rule => ({ ...rule })),
    apply(dir, payload, dst = '') {
      const result = applyRules([...profileRules, ...rules], dir, payload, isFeatureOn, dst);
      for (const id of result.matched) hits.set(id, (hits.get(id) || 0) + 1);
      return result;
    },
    exportRules() {
      return JSON.stringify(rules.map(({ id, ...rest }) => rest), null, 2) + '\n';
    },
    importRules(raw) {
      const list = Array.isArray(raw) ? raw : (raw && Array.isArray(raw.rules) ? raw.rules : null);
      if (!list) return 0;
      let imported = 0;
      for (const item of list) {
        const rule = normalizeRule({ ...item, id: nextId }, rules.length);
        if (!rule) continue;
        nextId += 1;
        rules.push(rule);
        imported += 1;
      }
      if (imported) persist();
      return imported;
    },
    capture,
    packets(filter = {}) {
      let list = packets.map(packet => ({ ...packet }));
      if (filter.dir) list = list.filter(packet => packet.dir === filter.dir);
      const limit = Number(filter.limit);
      if (Number.isSafeInteger(limit) && limit > 0) list = list.slice(-limit);
      return list;
    },
    clearPackets() {
      packets.length = 0;
    },
  };
}

module.exports = { createEngine, applyRules, normalizeRule, loadRules, saveRules };
