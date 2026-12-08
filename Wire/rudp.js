'use strict';
/**
 * Free Fire RUDP header auto-decoder and 16-round little-endian QQ-TEA cipher.
 *
 * Matches GCommon.UDPMsgPacket / GCommon.NetworkCryptologyUtil from libil2cpp.so:
 *   - 10-byte RUDP header: [0]=msgKey, [1]=crc8, [2..3]^s=seq(BE),
 *     [4]^s=channel, [5]^s=flags, [6..7]^s=cmd(LE), [8..9]^s=payloadLen(LE)
 *   - 8-byte non-RUDP control header: [0]=msgKey, [1]=crc8, [2..3]^s=ch/flags,
 *     [4..5]^s=cmd(LE), [6..7]^s=payloadLen(LE)
 *   - Payload: 16-round QQ-TEA (DELTA=0x9E3779B9, SALT_LEN=2, ZERO_LEN=7, LE u32)
 */

const DELTA = 0x9e3779b9;
const ROUNDS = 16;
const SUM_INIT = (DELTA << 4) >>> 0; // 0xe3779b90
const SALT_LEN = 2;
const ZERO_LEN = 7;

function cleanTeaKey(hex) {
  if (typeof hex !== 'string') return null;
  const cleaned = hex.replace(/[^0-9a-f]/gi, '').toLowerCase();
  if (cleaned.length !== 32) return null;
  return Buffer.from(cleaned, 'hex');
}

/**
 * Auto-detect Free Fire RUDP (10-byte header) or control UDP (8-byte header)
 * by recovering the single-byte header XOR mask from the payload length field.
 */
function parseHeader(buf) {
  if (!Buffer.isBuffer(buf) || buf.length < 8) return null;

  if (buf.length >= 10) {
    const payloadLen = buf.length - 10;
    const xor = buf[9] ^ ((payloadLen >> 8) & 0xff);
    const decodedLen = (buf[8] ^ xor) | ((buf[9] ^ xor) << 8);
    const channel = buf[4] ^ xor;
    const flags = buf[5] ^ xor;
    if (decodedLen === payloadLen && payloadLen > 0 && flags <= 0x1f && channel <= 0x3f) {
      const seq = ((buf[2] ^ xor) << 8) | (buf[3] ^ xor);
      const cmd = (buf[6] ^ xor) | ((buf[7] ^ xor) << 8);
      return {
        isRudp: true,
        headerLen: 10,
        msgKey: buf[0],
        sub: buf[1],
        xor,
        seq,
        channel,
        flags,
        encrypted: (flags & 1) !== 0 || (payloadLen >= 16 && payloadLen % 8 === 0),
        cmd,
        payloadLen,
        payloadOffset: 10,
      };
    }
  }

  const ctrlLen = buf.length - 8;
  if (ctrlLen > 0) {
    const xor = buf[7] ^ ((ctrlLen >> 8) & 0xff);
    const decodedLen = (buf[6] ^ xor) | ((buf[7] ^ xor) << 8);
    const channel = buf[2] ^ xor;
    const flags = buf[3] ^ xor;
    if (decodedLen === ctrlLen && channel === 0 && flags === 0) {
      const cmd = (buf[4] ^ xor) | ((buf[5] ^ xor) << 8);
      return {
        isRudp: false,
        headerLen: 8,
        msgKey: buf[0],
        sub: buf[1],
        xor,
        seq: null,
        channel,
        flags,
        encrypted: false,
        cmd,
        payloadLen: ctrlLen,
        payloadOffset: 8,
      };
    }
  }

  return null;
}

function readKeyWords(key) {
  return [
    key.readUInt32LE(0),
    key.readUInt32LE(4),
    key.readUInt32LE(8),
    key.readUInt32LE(12),
  ];
}

function teaEncryptBlock(block, k) {
  let v0 = block.readUInt32LE(0);
  let v1 = block.readUInt32LE(4);
  let sum = 0;
  for (let i = 0; i < ROUNDS; i++) {
    sum = (sum + DELTA) >>> 0;
    const a = (k[0] + ((v1 << 4) >>> 0)) >>> 0;
    const b = (sum + v1) >>> 0;
    const c = (k[1] + (v1 >>> 5)) >>> 0;
    v0 = (v0 + ((a ^ b ^ c) >>> 0)) >>> 0;

    const d = (k[2] + ((v0 << 4) >>> 0)) >>> 0;
    const e = (v0 + sum) >>> 0;
    const f = (k[3] + (v0 >>> 5)) >>> 0;
    v1 = (v1 + ((d ^ e ^ f) >>> 0)) >>> 0;
  }
  const out = Buffer.allocUnsafe(8);
  out.writeUInt32LE(v0, 0);
  out.writeUInt32LE(v1, 4);
  return out;
}

function teaDecryptBlock(block, k) {
  let v0 = block.readUInt32LE(0);
  let v1 = block.readUInt32LE(4);
  let sum = SUM_INIT;
  for (let i = 0; i < ROUNDS; i++) {
    const d = (k[2] + ((v0 << 4) >>> 0)) >>> 0;
    const e = (v0 + sum) >>> 0;
    const f = (k[3] + (v0 >>> 5)) >>> 0;
    v1 = (v1 - ((d ^ e ^ f) >>> 0)) >>> 0;

    const a = (k[0] + ((v1 << 4) >>> 0)) >>> 0;
    const b = (sum + v1) >>> 0;
    const c = (k[1] + (v1 >>> 5)) >>> 0;
    v0 = (v0 - ((a ^ b ^ c) >>> 0)) >>> 0;

    sum = (sum - DELTA) >>> 0;
  }
  const out = Buffer.allocUnsafe(8);
  out.writeUInt32LE(v0, 0);
  out.writeUInt32LE(v1, 4);
  return out;
}

function xor8(a, b) {
  const out = Buffer.allocUnsafe(8);
  for (let i = 0; i < 8; i++) out[i] = a[i] ^ b[i];
  return out;
}

function qqTeaDecrypt(cipher, key) {
  if (!Buffer.isBuffer(cipher) || !Buffer.isBuffer(key) || key.length !== 16) return null;
  if (cipher.length < 16 || cipher.length % 8 !== 0) return null;
  const k = readKeyWords(key);
  let prePlain = teaDecryptBlock(cipher.subarray(0, 8), k);
  const padLen = prePlain[0] & 7;
  const plainLen = cipher.length - padLen - 1 - SALT_LEN - ZERO_LEN;
  if (plainLen < 0) return null;

  let preCrypt = Buffer.alloc(8, 0);
  let offset = 8;
  let pos = padLen + 1;

  const nextBlock = () => {
    if (offset + 8 > cipher.length) return false;
    const cur = cipher.subarray(offset, offset + 8);
    preCrypt = cipher.subarray(offset - 8, offset);
    prePlain = teaDecryptBlock(xor8(prePlain, cur), k);
    offset += 8;
    pos = 0;
    return true;
  };

  for (let salt = 1; salt <= SALT_LEN; ) {
    if (pos < 8) {
      pos++;
      salt++;
    } else if (!nextBlock()) {
      return null;
    }
  }

  const out = Buffer.allocUnsafe(plainLen);
  for (let i = 0; i < plainLen; ) {
    if (pos < 8) {
      out[i++] = prePlain[pos] ^ preCrypt[pos];
      pos++;
    } else if (!nextBlock()) {
      return null;
    }
  }

  for (let z = 1; z <= ZERO_LEN; ) {
    if (pos < 8) {
      if ((prePlain[pos] ^ preCrypt[pos]) !== 0) return null;
      pos++;
      z++;
    } else if (!nextBlock()) {
      return null;
    }
  }

  return out;
}

function qqTeaEncrypt(plain, key, salt = null) {
  if (!Buffer.isBuffer(plain) || !Buffer.isBuffer(key) || key.length !== 16) return null;
  const k = readKeyWords(key);
  let padLen = (plain.length + 1 + SALT_LEN + ZERO_LEN) % 8;
  if (padLen !== 0) padLen = 8 - padLen;
  const totalLen = 1 + padLen + SALT_LEN + plain.length + ZERO_LEN;
  const padded = Buffer.alloc(totalLen, 0);
  padded[0] = padLen;
  if (Buffer.isBuffer(salt) && salt.length >= SALT_LEN) {
    salt.copy(padded, 1 + padLen, 0, SALT_LEN);
  }
  plain.copy(padded, 1 + padLen + SALT_LEN);

  const out = Buffer.allocUnsafe(totalLen);
  let prevCipher = Buffer.alloc(8, 0);
  let prevPlainXor = Buffer.alloc(8, 0);

  for (let off = 0; off < totalLen; off += 8) {
    const plainXor = xor8(padded.subarray(off, off + 8), prevCipher);
    const enc = teaEncryptBlock(plainXor, k);
    const crypted = xor8(enc, prevPlainXor);
    crypted.copy(out, off);
    prevCipher = crypted;
    prevPlainXor = plainXor;
  }

  return out;
}

function decryptPacket(buf, keyBuf) {
  if (!keyBuf) return null;
  const header = parseHeader(buf);
  if (!header || !header.isRudp) return null;
  const payload = buf.subarray(header.payloadOffset);
  if (payload.length < 16 || payload.length % 8 !== 0) return null;
  const plain = qqTeaDecrypt(payload, keyBuf);
  if (!plain) return null;
  return { header, plain };
}

function reencryptPacket(buf, header, newPlain, keyBuf) {
  if (!keyBuf || !header || !header.isRudp) return null;
  const enc = qqTeaEncrypt(newPlain, keyBuf);
  if (!enc) return null;
  const out = Buffer.allocUnsafe(header.headerLen + enc.length);
  buf.subarray(0, header.headerLen).copy(out, 0);
  if (enc.length !== header.payloadLen) {
    out[8] = (enc.length & 0xff) ^ header.xor;
    out[9] = ((enc.length >> 8) & 0xff) ^ header.xor;
  }
  enc.copy(out, header.headerLen);
  return out;
}

module.exports = {
  cleanTeaKey,
  parseHeader,
  qqTeaDecrypt,
  qqTeaEncrypt,
  decryptPacket,
  reencryptPacket,
};
