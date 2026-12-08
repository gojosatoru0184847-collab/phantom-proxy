'use strict';
/**
 * Frida hook for Free Fire (arm64 libil2cpp.so) to capture per-match QQ-TEA session keys
 * and inspect decrypted/plaintext RUDP payloads at runtime.
 *
 * Verified offsets (Assembly-CSharp -> libil2cpp.so arm64):
 *   - GCommon.NetworkCryptologyUtil::TeaDecrypt = 0x82db510
 *   - GCommon.NetworkCryptologyUtil::TeaEncrypt = 0x82dbd48
 *
 * Calling convention (arm64 IL2CPP):
 *   (this=x0, byte[] inBuf=x1, int inLen=x2, byte[] key=x3, byte[] outBuf=x4, ref int outLen=x5)
 *
 * Usage:
 *   frida -U -n "Free Fire" -l tools/frida_tea_hook.js
 * Then paste the printed 32-hex TeaKey into Phantom Console (/api/v1/rudp/key).
 */

const RVA_TEA_DECRYPT = 0x82db510;
const RVA_TEA_ENCRYPT = 0x82dbd48;

const seenKeys = new Set();

function toHex(bytes) {
  let s = '';
  for (let i = 0; i < bytes.length; i++) {
    s += ('0' + (bytes[i] & 0xff).toString(16)).slice(-2);
  }
  return s;
}

function readIl2CppBytes(arrPtr, maxLen) {
  if (arrPtr.isNull()) return null;
  const len = arrPtr.add(0x18).readU32();
  const n = Math.min(len, maxLen);
  if (n <= 0) return new Uint8Array(0);
  const ab = arrPtr.add(0x20).readByteArray(n);
  return ab ? new Uint8Array(ab) : null;
}

function recordKey(tag, keyPtr) {
  const key = readIl2CppBytes(keyPtr, 16);
  if (!key || key.length !== 16) return null;
  const hex = toHex(key);
  if (!seenKeys.has(hex)) {
    seenKeys.add(hex);
    console.log('[KEY][' + tag + '] TEA_KEY=' + hex);
  }
  return hex;
}

function installHooks() {
  const mod = Process.findModuleByName('libil2cpp.so');
  if (!mod) {
    setTimeout(installHooks, 500);
    return;
  }
  console.log('[*] libil2cpp.so base=' + mod.base);

  const decryptPtr = mod.base.add(RVA_TEA_DECRYPT);
  const encryptPtr = mod.base.add(RVA_TEA_ENCRYPT);

  Interceptor.attach(decryptPtr, {
    onEnter(args) {
      this.keyHex = recordKey('DEC', args[3]);
      this.outBuf = args[4];
      this.outLenPtr = args[5];
    },
    onLeave(retval) {
      if (retval.toInt32() === 0 || this.outLenPtr.isNull()) return;
      const outLen = this.outLenPtr.readS32();
      if (outLen <= 0 || outLen > 512) return;
      const plain = readIl2CppBytes(this.outBuf, outLen);
      if (plain) console.log('[S2C DEC] len=' + outLen + ' hex=' + toHex(plain));
    },
  });

  Interceptor.attach(encryptPtr, {
    onEnter(args) {
      this.keyHex = recordKey('ENC', args[3]);
      const inLen = args[2].toInt32();
      if (inLen > 0 && inLen <= 512) {
        const plain = readIl2CppBytes(args[1], inLen);
        if (plain) console.log('[C2S ENC] len=' + inLen + ' hex=' + toHex(plain));
      }
    },
  });

  console.log('[+] Hooked TeaDecrypt @ ' + decryptPtr + ' & TeaEncrypt @ ' + encryptPtr);
}

setImmediate(installHooks);
