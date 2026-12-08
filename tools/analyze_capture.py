#!/usr/bin/env python3
"""Phan tich capture cua Phantom (bao gom auto-decode RUDP Free Fire + tuy chon giai ma QQ-TEA).

Dung:
  curl -s "http://IP:8080/api/v1/packets?limit=2000" -H "X-Api-Key: KEY" > cap.json
  python3 tools/analyze_capture.py cap.json
  python3 tools/analyze_capture.py cap.json --tea-key 00112233445566778899aabbccddeeff
"""
import argparse
import collections
import json
import math
import struct
import sys

DELTA = 0x9E3779B9
ROUNDS = 16
SUM_INIT = (DELTA << 4) & 0xFFFFFFFF


def tea_decrypt_block(block, k):
    v0, v1 = struct.unpack_from("<II", block)
    s = SUM_INIT
    for _ in range(ROUNDS):
        v1 = (v1 - (((k[2] + ((v0 << 4) & 0xFFFFFFFF)) ^ (v0 + s) ^ (k[3] + (v0 >> 5))) & 0xFFFFFFFF)) & 0xFFFFFFFF
        v0 = (v0 - (((k[0] + ((v1 << 4) & 0xFFFFFFFF)) ^ (v1 + s) ^ (k[1] + (v1 >> 5))) & 0xFFFFFFFF)) & 0xFFFFFFFF
        s = (s - DELTA) & 0xFFFFFFFF
    return struct.pack("<II", v0, v1)


def qq_tea_decrypt(cipher, key):
    if len(key) != 16 or len(cipher) < 16 or len(cipher) % 8 != 0:
        return None
    k = struct.unpack("<4I", key)
    pre_plain = tea_decrypt_block(cipher[:8], k)
    pad_len = pre_plain[0] & 7
    plain_len = len(cipher) - pad_len - 10
    if plain_len < 0:
        return None

    pre_crypt = b"\x00" * 8
    offset = 8
    pos = pad_len + 1

    def next_block():
        nonlocal pre_plain, pre_crypt, offset, pos
        if offset + 8 > len(cipher):
            return False
        cur = cipher[offset:offset + 8]
        pre_crypt = cipher[offset - 8:offset]
        xored = bytes(a ^ b for a, b in zip(pre_plain, cur))
        pre_plain = tea_decrypt_block(xored, k)
        offset += 8
        pos = 0
        return True

    salt = 1
    while salt <= 2:
        if pos < 8:
            pos += 1
            salt += 1
        elif not next_block():
            return None

    out = bytearray(plain_len)
    i = 0
    while i < plain_len:
        if pos < 8:
            out[i] = pre_plain[pos] ^ pre_crypt[pos]
            pos += 1
            i += 1
        elif not next_block():
            return None

    z = 1
    while z <= 7:
        if pos < 8:
            if (pre_plain[pos] ^ pre_crypt[pos]) != 0:
                return None
            pos += 1
            z += 1
        elif not next_block():
            return None

    return bytes(out)


def parse_rudp_header(buf):
    if len(buf) >= 10:
        plen = len(buf) - 10
        xor = buf[9] ^ ((plen >> 8) & 0xFF)
        dlen = (buf[8] ^ xor) | ((buf[9] ^ xor) << 8)
        ch = buf[4] ^ xor
        fl = buf[5] ^ xor
        if dlen == plen and plen > 0 and fl <= 0x1F and ch <= 0x3F:
            seq = ((buf[2] ^ xor) << 8) | (buf[3] ^ xor)
            cmd = (buf[6] ^ xor) | ((buf[7] ^ xor) << 8)
            return {
                "is_rudp": True,
                "header_len": 10,
                "xor": xor,
                "seq": seq,
                "channel": ch,
                "flags": fl,
                "cmd": cmd,
                "payload": buf[10:],
            }
    if len(buf) > 8:
        plen = len(buf) - 8
        xor = buf[7] ^ ((plen >> 8) & 0xFF)
        dlen = (buf[6] ^ xor) | ((buf[7] ^ xor) << 8)
        ch = buf[2] ^ xor
        fl = buf[3] ^ xor
        if dlen == plen and ch == 0 and fl == 0:
            cmd = (buf[4] ^ xor) | ((buf[5] ^ xor) << 8)
            return {
                "is_rudp": False,
                "header_len": 8,
                "xor": xor,
                "seq": None,
                "channel": ch,
                "flags": fl,
                "cmd": cmd,
                "payload": buf[8:],
            }
    return None


def load(path):
    data = json.load(open(path, encoding="utf-8"))
    packets = data.get("packets", data) if isinstance(data, dict) else data
    out = []
    truncated = 0
    for p in packets:
        raw = p.get("hex", "")
        if raw.endswith("..."):
            truncated += 1
            continue
        try:
            out.append({
                "dir": p.get("dir", "?"),
                "dst": p.get("dst", "?"),
                "raw": bytes.fromhex(raw),
                "at": p.get("at", 0),
                "rudp": p.get("rudp"),
            })
        except ValueError:
            continue
    return out, truncated


def entropy(counter, total):
    return -sum((n / total) * math.log2(n / total) for n in counter.values() if n)


def report(packets, truncated=0, tea_key=None):
    print(f"goi hop le: {len(packets)}" + (f" (bo qua {truncated} goi bi cat)" if truncated else ""))

    rudp_count = 0
    ctrl_count = 0
    other_count = 0
    dec_count = 0
    ep_stats = collections.defaultdict(lambda: {"rudp": 0, "ctrl": 0, "gaps": 0, "cmds": collections.Counter(), "last_seq": {}})
    groups = collections.defaultdict(list)

    for pkt in packets:
        raw = pkt["raw"]
        h = parse_rudp_header(raw)
        if not h:
            other_count += 1
            groups[(pkt["dst"], pkt["dir"], "raw", len(raw))].append((pkt["at"], raw, None))
            continue

        ep = ep_stats[pkt["dst"]]
        ep["cmds"][h["cmd"]] += 1
        if h["is_rudp"]:
            rudp_count += 1
            ep["rudp"] += 1
            prev = ep["last_seq"].get(pkt["dir"])
            if prev is not None and h["seq"] > prev + 1 and (h["seq"] - prev) < 1000:
                ep["gaps"] += h["seq"] - prev - 1
            if prev is None or h["seq"] > prev or (prev - h["seq"]) > 60000:
                ep["last_seq"][pkt["dir"]] = h["seq"]
        else:
            ctrl_count += 1
            ep["ctrl"] += 1

        plain = None
        if h["is_rudp"] and tea_key:
            plain = qq_tea_decrypt(h["payload"], tea_key)
            if plain is not None:
                dec_count += 1
        tag = f"{'rudp' if h['is_rudp'] else 'ctrl'}:0x{h['cmd']:04x}"
        analyze_bytes = plain if plain is not None else h["payload"]
        groups[(pkt["dst"], pkt["dir"], tag, len(raw))].append((pkt["at"], raw, analyze_bytes))

    print(f"phan loai: RUDP={rudp_count}, CTRL={ctrl_count}, non-RUDP={other_count}" +
          (f", TEA-decrypted={dec_count}" if tea_key else ""))

    for dst, st in sorted(ep_stats.items(), key=lambda kv: -(kv[1]["rudp"] + kv[1]["ctrl"])):
        cmds = " ".join(f"0x{c:04x}:{n}" for c, n in st["cmds"].most_common(6))
        print(f"  endpoint {dst}: rudp={st['rudp']} ctrl={st['ctrl']} seq_gaps={st['gaps']} cmds=[{cmds}]")

    for (dst, direction, tag, length), items in sorted(groups.items(), key=lambda kv: -len(kv[1])):
        if len(items) < 2:
            continue
        items.sort(key=lambda x: x[0])
        view = [sub if sub is not None else raw for _, raw, sub in items]
        mode_note = "TEA-plain" if items[0][2] is not None and tag.startswith("rudp:") and tea_key else ("payload" if tag != "raw" else "raw")
        print(f"\n== {dst}  {direction}  {tag}  wire_len={length}  n={len(items)} ({mode_note}) ==")
        n = min(len(p) for p in view)
        if n == 0:
            print("  (empty payload)")
            continue
        fixed, varying = [], []
        for i in range(n):
            values = collections.Counter(p[i] for p in view)
            if len(values) == 1:
                fixed.append((i, values.most_common(1)[0][0]))
            else:
                varying.append((i, entropy(values, len(view)), values.most_common(2)))
        print(f"  byte co dinh ({len(fixed)}): " + " ".join(f"[{i}]={v:02x}" for i, v in fixed[:20]))
        if varying:
            print("  byte bien thien (entropy cao nhat):")
            for i, ent, top in sorted(varying, key=lambda x: -x[1])[:8]:
                tops = ", ".join(f"{v:02x}x{c}" for v, c in top)
                print(f"    [{i:3}] entropy={ent:.2f}  {tops}")
        if len(items) >= 3:
            counters = []
            for i in range(n):
                deltas = collections.Counter((b[i] - a[i]) & 0xFF for a, b in zip(view, view[1:]))
                if len(deltas) == 1 and next(iter(deltas)) in (1, 2, 4):
                    counters.append((i, next(iter(deltas))))
            if counters:
                print("  field dem (+const): " + ", ".join(f"[{i}]+{d}" for i, d in counters[:8]))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Analyze Phantom captured packets & Free Fire RUDP/QQ-TEA.")
    parser.add_argument("capture", help="Path to captured JSON file")
    parser.add_argument("--tea-key", default="", help="Optional 32 hex chars QQ-TEA session key")
    args = parser.parse_args()
    key_bytes = None
    if args.tea_key:
        cleaned = "".join(ch for ch in args.tea_key if ch in "0123456789abcdefABCDEF")
        if len(cleaned) != 32:
            print("ERROR: --tea-key must be 32 hex characters (16 bytes)", file=sys.stderr)
            raise SystemExit(2)
        key_bytes = bytes.fromhex(cleaned)
    pkts, trunc = load(args.capture)
    report(pkts, trunc, key_bytes)
