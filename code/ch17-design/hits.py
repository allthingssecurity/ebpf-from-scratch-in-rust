# Runs of each hook per CPU between two scrapes of shopwatch.
# Usage: python3 hits.py BEFORE AFTER
import re, sys

def runs(path):
    pat = r'shopwatch_hook_runs_total\{hook="(\w+)",cpu="(\d)"\} (\d+)'
    return {(h, c): int(n) for h, c, n in re.findall(pat, open(path).read())}

b, a = runs(sys.argv[1]), runs(sys.argv[2])
print(f"{'hook':<20}{'CPU 0':>10}{'CPU 1':>10}")
for hook in dict.fromkeys(h for h, _ in a):
    n = [a[(hook, c)] - b[(hook, c)] for c in "01"]
    print(f"{hook:<20}{n[0]:>10}{n[1]:>10}")
