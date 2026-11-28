# Run counts and run time of shopwatch's programs, from bpftool's JSON.
# Usage: python3 progstats.py PROGS.json SECONDS
import json, sys

secs = float(sys.argv[2])
rows = [p for p in json.load(open(sys.argv[1]))
        if any(x.get("comm") == "shopwatch" for x in p.get("pids", []))]
print(f"{'program':<16}{'type':<14}{'runs/s':>10}{'ns/run':>8}{'ms/s':>7}")
total = 0
for p in sorted(rows, key=lambda p: -p.get("run_time_ns", 0)):
    n, t = p.get("run_cnt", 0), p.get("run_time_ns", 0)
    total += t
    print(f"{p['name']:<16}{p['type']:<14}{n / secs:>10.0f}"
          f"{t / max(n, 1):>8.0f}{t / secs / 1e6:>7.2f}")
print(f"all {len(rows)} programs: {total / secs / 1e6:.2f} ms of CPU"
      " per second")
