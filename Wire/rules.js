'use strict';
// Packet rule engine: match bytes in relayed traffic and drop / replace / replay / delay,
// plus optional Free Fire RUDP header filtering and QQ-TEA payload decrypt/rewrite.
const fs = require('node:fs');
const { cleanTeaKey, parseHeader, decryptPacket, reencryptPacket } = require('./rudp');

const ACTIONS = ['drop', 'replace', 'replay', 'delay'];
const DIRECTIONS = ['c2s', 's2c', 'both'];

function cleanHex(value) {
  return typeof value === 'string' ? value.replace(/[^0-9a-f]/gi, '').toLowerCase() : '';
}

// Match pattern: hex bytes and '?' nibble wildcards ('??' = any byte, '?e' = low nibble 0xe).
function cleanPattern(value) {
  if (typeof value !== 'string') return '';
  const pattern = value.replace(/[^0-9a-f?]/gi, '').toLowerCase();
  if (!pattern || pattern.length % 2 || /^\?+$/.test(pattern)) return '';
  return pattern;
}

function parseOptionalInt(value, min, max) {
  if (value === null || value === undefined || value === '') return null;
  let num;
  if (typeof value === 'string' && /^0x[0-9a-f]+$/i.test(value.trim())) {
    num = parseInt(value.trim(), 16);
  } else {
    num = Number(value);
  }
  if (!Number.isInteger(num) || num < min || num > max) return null;
  return num;
}

function normalizeRule(raw, index) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const match = cleanPattern(raw.match);
  const dst = typeof raw.dst === 'string' ? raw.dst.trim().slice(0, 60) : '';
  const minLen = parseOptionalInt(raw.min_len ?? raw.minLen, 1, 65535);
  const maxLen = parseOptionalInt(raw.max_len ?? raw.maxLen, 1, 65535);
  const rudpOnly = Boolean(raw.rudp_only ?? raw.rudpOnly);
  const rudpCmd = parseOptionalInt(raw.rudp_cmd ?? raw.rudpCmd, 0, 65535);
  const decrypted = Boolean(raw.decrypted);
  const hasFilter = Boolean(match || dst || minLen != null || maxLen != null || rudpOnly || rudpCmd != null);
  if (!hasFilter) return null;
  const action = ACTIONS.includes(raw.action) ? raw.action : 'replace';
  const replace = cleanHex(raw.replace);
  if (action === 'replace' && (!match || !replace || replace.length % 2 || replace.length !== match.length)) return null;
  if (action === 'replay' && match && (!replace || replace.length % 2 || replace.length !== match.length)) return null;
  const count = Math.max(1, Math.min(5, Number(raw.count) || 1));
  const rawDelay = raw.delay_ms ?? raw.delayMs;
  return {
    id: Number.isInteger(raw.id) && raw.id > 0 ? raw.id : index + 1,
    dir: DIRECTIONS.includes(raw.dir) ? raw.dir : 'c2s',
    match,
    offset: Number.isInteger(raw.offset) && raw.offset >= 0 ? raw.offset : null,
    action,
    replace: action === 'drop' || action === 'delay' ? '' : replace,
    count: action === 'replay' ? count : 1,
    delayMs: action === 'delay' ? Math.max(1, Math.min(2000, Number(rawDelay) || 100)) : 0,
    stop: raw.stop === true,
    feature: typeof raw.feature === 'string' && raw.feature ? raw.feature.slice(0, 40) : null,
    dst,
    minLen,
    maxLen: maxLen != null && minLen != null && maxLen < minLen ? minLen : maxLen,
    rudpOnly,
    rudpCmd,
    decrypted,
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
  if (index < 0 || index + pattern.length / 2 > buf.length) return false;
  for (let i = 0; i < pattern.length; i += 2) {
    const byte = buf[index + i / 2];
    const hi = pattern[i];
    const lo = pattern[i + 1];
    if (hi !== '?' && ((byte >> 4) & 0xf) !== parseInt(hi, 16)) return false;
    if (lo !== '?' && (byte & 0xf) !== parseInt(lo, 16)) return false;
  }
  return true;
}

function locate(buf, pattern, offset, startFrom = 0) {
  const size = pattern.length / 2;
  if (offset != null) {
    if (startFrom > offset) return -1;
    return matchAt(buf, pattern, offset) ? offset : -1;
  }
  for (let i = Math.max(0, startFrom); i + size <= buf.length; i++) {
    if (matchAt(buf, pattern, i)) return i;
  }
  return -1;
}

function collectPositions(target, rule) {
  if (!rule.match) return [0];
  const size = rule.match.length / 2;
  const positions = [];
  let index = locate(target, rule.match, rule.offset, 0);
  while (index >= 0) {
    positions.push(index);
    if (rule.offset != null) break;
    index = locate(target, rule.match, null, index + size);
  }
  return positions;
}

function matchesMetadata(rule, dir, payload, isFeatureOn, dst, rudp) {
  if (!rule.enabled || (rule.dir !== 'both' && rule.dir !== dir)) return false;
  if (rule.feature && !isFeatureOn(rule.feature)) return false;
  if (rule.dst && !dst.includes(rule.dst)) return false;
  if (rule.minLen != null && payload.length < rule.minLen) return false;
  if (rule.maxLen != null && payload.length > rule.maxLen) return false;
  if ((rule.rudpOnly || rule.rudpCmd != null) && (!rudp || !rudp.isRudp)) return false;
  if (rule.rudpCmd != null && rudp.cmd !== rule.rudpCmd) return false;
  return true;
}

function applyRules(rules, dir, payload, isFeatureOn = () => true, dst = '', opts = {}) {
  const rudp = opts.parsedHeader !== undefined ? opts.parsedHeader : parseHeader(payload);
  const teaKey = opts.teaKey || null;
  let decAttempted = false;
  let decInfo = null;
  let plainBuf = null;
  let plainDirty = false;
  let current = payload;
  const extra = [];
  const delays = [0];
  const matched = [];

  const ensureDecrypted = () => {
    if (!decAttempted) {
      decAttempted = true;
      if (teaKey && rudp && rudp.isRudp) {
        decInfo = decryptPacket(payload, teaKey);
        if (decInfo) plainBuf = Buffer.from(decInfo.plain);
      }
    }
    return plainBuf;
  };

  const flushPlain = () => {
    if (!plainDirty || !decInfo) return;
    const reenc = reencryptPacket(current, decInfo.header, plainBuf, teaKey);
    if (reenc) current = reenc;
    plainDirty = false;
  };

  for (const rule of rules) {
    if (!matchesMetadata(rule, dir, payload, isFeatureOn, dst, rudp)) continue;

    let target = current;
    if (rule.decrypted) {
      target = ensureDecrypted();
      if (!target) continue;
    }

    const positions = collectPositions(target, rule);
    if (!positions.length) continue;

    matched.push(rule.id);
    if (rule.action === 'drop') return { payloads: [], delays: [], matched, rudp };
    if (rule.action === 'delay') {
      delays[0] += rule.delayMs;
      if (rule.stop) break;
      continue;
    }
    if ((rule.action === 'replace' || rule.action === 'replay') && rule.replace) {
      const replacement = Buffer.from(rule.replace, 'hex');
      const out = Buffer.from(target);
      for (const pos of positions) replacement.copy(out, pos);
      if (rule.decrypted) {
        plainBuf = out;
        plainDirty = true;
      } else {
        current = out;
      }
    }
    if (rule.action === 'replay') {
      flushPlain();
      for (let n = 1; n < rule.count; n++) {
        extra.push(Buffer.from(current));
        delays.push(0);
      }
    }
    if (rule.stop) break;
  }

  flushPlain();
  return { payloads: [current, ...extra], delays, matched, rudp };
}

function summarizeRudp(header, plain) {
  if (!header) return null;
  const out = {
    isRudp: header.isRudp,
    seq: header.seq,
    channel: header.channel,
    flags: header.flags,
    cmd: header.cmd,
    xor: header.xor,
    payloadLen: header.payloadLen,
    encrypted: header.encrypted,
  };
  if (plain) {
    out.decLen = plain.length;
    out.decHex = plain.length > 256 ? plain.subarray(0, 256).toString('hex') + '...' : plain.toString('hex');
  }
  return out;
}

function createEngine({ limit = 200, rulesFile = null, teaKey = null, log = () => {}, isFeatureOn = () => true, profiles = {} } = {}) {
  let rules = rulesFile ? loadRules(rulesFile) : [];
  let teaKeyBuf = cleanTeaKey(teaKey);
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
  const rudpEndpoints = new Map();
  const rudpCmds = new Map();
  const labelsFile = rulesFile ? rulesFile + '.labels.json' : null;
  const rudpLabels = {};
  if (labelsFile) {
    try {
      const saved = JSON.parse(fs.readFileSync(labelsFile, 'utf8'));
      if (saved && typeof saved === 'object' && !Array.isArray(saved)) {
        for (const [k, v] of Object.entries(saved)) {
          const cmd = Number(k);
          if (Number.isInteger(cmd) && cmd >= 0 && cmd <= 65535 && typeof v === 'string' && v.trim()) {
            rudpLabels[cmd] = v.trim().slice(0, 40);
          }
        }
      }
    } catch {}
  }

  function persist() {
    if (!rulesFile) return;
    try {
      saveRules(rulesFile, rules);
    } catch (error) {
      log('warn', 'rules save: ' + error.message);
    }
  }

  function recordRudpEndpoint(dst, dir, header, plain) {
    if (!header || !dst) return;
    if (!rudpEndpoints.has(dst) && rudpEndpoints.size >= 100) {
      const oldest = rudpEndpoints.keys().next().value;
      rudpEndpoints.delete(oldest);
    }
    let entry = rudpEndpoints.get(dst);
    if (!entry) {
      entry = {
        dst,
        packets: 0,
        rudpPackets: 0,
        ctrlPackets: 0,
        decrypted: 0,
        seqGaps: 0,
        lastSeq: { c2s: null, s2c: null },
        lastXor: null,
        cmds: {},
        lastAt: 0,
      };
      rudpEndpoints.set(dst, entry);
    }
    entry.packets += 1;
    entry.lastXor = header.xor;
    entry.lastAt = Date.now();
    if (header.isRudp) {
      entry.rudpPackets += 1;
      const prev = entry.lastSeq[dir];
      if (prev != null && header.seq > prev + 1 && header.seq - prev < 1000) {
        entry.seqGaps += header.seq - prev - 1;
      }
      if (prev == null || header.seq > prev || prev - header.seq > 60000) {
        entry.lastSeq[dir] = header.seq;
      }
    } else {
      entry.ctrlPackets += 1;
    }
    const cmdKey = '0x' + header.cmd.toString(16).padStart(4, '0');
    entry.cmds[cmdKey] = (entry.cmds[cmdKey] || 0) + 1;
    if (plain) entry.decrypted += 1;
    if (header.isRudp) {
      let agg = rudpCmds.get(header.cmd);
      if (!agg) {
        agg = { cmd: header.cmd, count: 0, c2s: 0, s2c: 0, minLen: Infinity, maxLen: 0, sumLen: 0, decrypted: 0, endpoints: {}, lastAt: 0 };
        rudpCmds.set(header.cmd, agg);
      }
      agg.count += 1;
      if (dir === 'c2s') agg.c2s += 1; else agg.s2c += 1;
      agg.minLen = Math.min(agg.minLen, header.payloadLen);
      agg.maxLen = Math.max(agg.maxLen, header.payloadLen);
      agg.sumLen += header.payloadLen;
      agg.endpoints[dst] = (agg.endpoints[dst] || 0) + 1;
      agg.lastAt = Date.now();
      if (plain) agg.decrypted += 1;
    }
  }

  function capture(dir, data, meta = {}) {
    const skipRudp = meta.proto === 'tcp';
    const header = skipRudp ? null : parseHeader(data);
    let dec = null;
    if (header && header.isRudp && teaKeyBuf) {
      dec = decryptPacket(data, teaKeyBuf);
    }
    if (header && meta.dst) recordRudpEndpoint(meta.dst, dir, header, dec ? dec.plain : null);
    const hex = data.length > 1024 ? data.subarray(0, 1024).toString('hex') + '...' : data.toString('hex');
    const rudp = meta.rudp !== undefined ? meta.rudp : summarizeRudp(header, dec ? dec.plain : null);
    const record = { at: Date.now(), dir, len: data.length, hex, ...meta };
    if (rudp) record.rudp = rudp;
    packets.push(record);
    while (packets.length > limit) packets.shift();
  }

  function getTeaKeyInfo() {
    return {
      configured: Boolean(teaKeyBuf),
      len: teaKeyBuf ? teaKeyBuf.length : 0,
      fingerprint: teaKeyBuf ? teaKeyBuf.subarray(0, 4).toString('hex') + '...' : '',
    };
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
    profiles: () => profileRules.map(rule => ({ ...rule, hits: hits.get(rule.id) || 0 })),
    apply(dir, payload, dst = '', opts = {}) {
      const result = applyRules([...profileRules, ...rules], dir, payload, isFeatureOn, dst, {
        teaKey: teaKeyBuf,
        ...opts,
      });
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
    setTeaKey(hex) {
      if (hex === null || hex === undefined || String(hex).trim() === '') {
        teaKeyBuf = null;
        return getTeaKeyInfo();
      }
      const parsed = cleanTeaKey(String(hex));
      if (!parsed) return null;
      teaKeyBuf = parsed;
      return getTeaKeyInfo();
    },
    getTeaKeyInfo,
    rudpStats() {
      return {
        teaKey: getTeaKeyInfo(),
        endpoints: Array.from(rudpEndpoints.values()).sort((a, b) => b.lastAt - a.lastAt),
      };
    },
    // Observed RUDP opcodes with editable labels, so rules can target a message type by name.
    rudpMessages() {
      const messages = Array.from(rudpCmds.values()).map(m => ({
        cmd: m.cmd,
        hex: '0x' + m.cmd.toString(16).padStart(4, '0'),
        label: rudpLabels[m.cmd] || '',
        count: m.count,
        c2s: m.c2s,
        s2c: m.s2c,
        minLen: m.minLen === Infinity ? 0 : m.minLen,
        maxLen: m.maxLen,
        avgLen: m.count ? Math.round(m.sumLen / m.count) : 0,
        decrypted: m.decrypted,
        endpoints: Object.entries(m.endpoints).sort((a, b) => b[1] - a[1]).slice(0, 5).map(([dst, n]) => ({ dst, n })),
        lastAt: m.lastAt,
      }));
      messages.sort((a, b) => b.count - a.count);
      return { labels: { ...rudpLabels }, messages };
    },
    setRudpLabel(cmd, label) {
      const num = Number(cmd);
      if (!Number.isInteger(num) || num < 0 || num > 65535) return null;
      const text = String(label == null ? '' : label).trim().slice(0, 40);
      if (text) rudpLabels[num] = text; else delete rudpLabels[num];
      if (labelsFile) {
        try { fs.writeFileSync(labelsFile, JSON.stringify(rudpLabels, null, 2)); }
        catch (error) { log('warn', 'labels save: ' + error.message); }
      }
      return { cmd: num, label: rudpLabels[num] || '', labels: { ...rudpLabels } };
    },
    capture,
    packets(filter = {}) {
      let list = packets.map(packet => ({ ...packet }));
      if (filter.dir) list = list.filter(packet => packet.dir === filter.dir);
      if (filter.dst) {
        const needle = String(filter.dst).toLowerCase();
        list = list.filter(packet => typeof packet.dst === 'string' && packet.dst.toLowerCase().includes(needle));
      }
      if (filter.rudp === true || filter.rudp === '1' || filter.rudp === 'true') {
        list = list.filter(packet => packet.rudp && packet.rudp.isRudp);
      }
      if (filter.cmd !== undefined && filter.cmd !== null && String(filter.cmd) !== '') {
        const raw = String(filter.cmd).trim();
        const cmd = /^0x[0-9a-f]+$/i.test(raw) ? parseInt(raw.slice(2), 16) : Number(raw);
        if (Number.isInteger(cmd)) list = list.filter(packet => packet.rudp && packet.rudp.cmd === cmd);
      }
      const max = Number(filter.limit);
      if (Number.isSafeInteger(max) && max > 0) list = list.slice(-max);
      return list;
    },
    clearPackets() {
      packets.length = 0;
      rudpEndpoints.clear();
      rudpCmds.clear();
    },
  };
}

module.exports = { createEngine, applyRules, normalizeRule, loadRules, saveRules };
