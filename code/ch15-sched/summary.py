#!/usr/bin/env python3
"""Summarise round.sh outputs: python3 summary.py ch15-round1.txt ..."""
import re, sys
from collections import defaultdict

rows = defaultdict(lambda: defaultdict(list))
order = []
for path in sys.argv[1:]:
    mode = None
    for line in open(path):
        m = re.match(r"== round \S+ mode (\S+): batch got (\d+) cs", line)
        if m:
            mode = m.group(1)
            if mode not in order:
                order.append(mode)
            rows[mode]["batch s"].append(int(m.group(2)) / 100)
            continue
        f = line.split()
        if mode and f and f[0] in ("products", "checkout", "cart", "search"):
            rows[mode][f[0] + " req/s"].append(float(f[2]))
            rows[mode][f[0] + " p50"].append(float(f[3]))
            rows[mode][f[0] + " p99"].append(float(f[4]))
cols = ["products req/s", "checkout p50", "checkout p99", "products p99",
        "batch s"]
print(f"{'mode':<8}" + "".join(f"{c:>26}" for c in cols))
for mode in order:
    cells = []
    for c in cols:
        v = rows[mode][c]
        mean = sum(v) / len(v)
        cells.append(f"{mean:7.1f} ({', '.join(f'{x:.1f}' for x in v)})")
    print(f"{mode:<8}" + "".join(f"{c:>26}" for c in cells))
