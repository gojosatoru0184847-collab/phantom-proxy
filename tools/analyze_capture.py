#!/usr/bin/env python3
"""Phan tich capture cua Phantom: nhom theo dst/dir/do dai, tim field co dinh,
byte hay doi, va field dem tang dan (sequence).

Dung:
  curl -s "http://IP:8080/api/v1/packets?limit=2000" -H "X-Api-Key: KEY" > cap.json
  python3 tools/analyze_capture.py cap.json
"""
import collections
import json
import statistics
import sys


def load(path):
    data = json.load(open(path))
    packets = data.get("packets", data) if isinstance(data, dict) else data
    out = []
    for p in packets:
        raw = p.get("hex", "")
        if raw.endswith("..."):
            continue  # bi cat, khong phan tich duoc
        try:
            out.append((p.get("dir", "?"), p.get("dst", "?"), bytes.fromhex(raw), p.get("at", 0)))
        except ValueError:
            continue
    return out


def entropy(counter, total):
    import math
    return -sum((n / total) * math.log2(n / total) for n in counter.values() if n)


def report(packets):
    print(f"goi hop le: {len(packets)}")
    groups = collections.defaultdict(list)
    for direction, dst, payload, at in packets:
        groups[(dst, direction, len(payload))].append((at, payload))

    for (dst, direction, length), items in sorted(groups.items(), key=lambda kv: -len(kv[1])):
        if len(items) < 3:
            continue
        items.sort()
        payloads = [p for _, p in items]
        print(f"\n== {dst}  {direction}  len={length}  n={len(items)} ==")
        n = min(len(p) for p in payloads)
        fixed, varying = [], []
        for i in range(n):
            values = collections.Counter(p[i] for p in payloads)
            if len(values) == 1:
                fixed.append((i, values.most_common(1)[0][0]))
            else:
                varying.append((i, entropy(values, len(payloads)), values.most_common(2)))
        print(f"  byte co dinh ({len(fixed)}): " + " ".join(f"[{i}]={v:02x}" for i, v in fixed[:20]))
        print("  byte bien thien (entropy cao nhat):")
        for i, ent, top in sorted(varying, key=lambda x: -x[1])[:8]:
            tops = ", ".join(f"{v:02x}x{c}" for v, c in top)
            print(f"    [{i:3}] entropy={ent:.2f}  {tops}")
        # field dem: hieu so giua 2 goi lien tiep co on dinh khong
        print("  field dem (delta on dinh giua 2 goi lien tiep):")
        found = False
        for i in range(n):
            deltas = collections.Counter((b[i] - a[i]) & 0xFF for (_, a), (_, b) in zip(items, items[1:]))
            if len(deltas) == 1 and list(deltas)[0] in (1, 2, 4):
                print(f"    [{i:3}] +{list(deltas)[0]} moi goi")
                found = True
        if not found:
            print("    (khong thay)")
        # prefix chung
        pre = 0
        while pre < n and len({p[pre] for p in payloads}) == 1:
            pre += 1
        if pre:
            print(f"  prefix chung {pre} byte: {payloads[0][:pre].hex()}")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print(__doc__)
        raise SystemExit(1)
    report(load(sys.argv[1]))
