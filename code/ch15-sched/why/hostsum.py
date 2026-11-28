#!/usr/bin/env python3
"""One line per round: host probe, then products req/s and checkout p99
per mode, and shopsched's rescue count. Usage: hostsum.py FILES..."""
import re, sys
for path in sys.argv[1:]:
    probe, cells, mode = "", [], None
    for line in open(path):
        m = re.match(r"== round (\S+) probe: matrixprod (\S+)", line)
        if m:
            rnd, probe = m.group(1), m.group(2)
        m = re.match(r"== round \S+ mode (\S+):", line)
        if m:
            mode = m.group(1)
        f = line.split()
        if f and f[0] == "products":
            rps = f[2]
        if f and f[0] == "checkout":
            p99 = f[4]
        if f and f[0] == "search" and mode:
            cells.append(f"{mode} {rps}/{p99}")
        m = re.search(r"batch rescued (\d+)", line)
        if m:
            cells.append(f"resc {m.group(1)}")
    print(rnd, "probe", probe, " ".join(cells))
