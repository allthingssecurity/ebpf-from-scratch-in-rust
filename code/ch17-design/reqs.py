# Requests per endpoint counted by shopwatch between two scrapes, next to
# what shop-load says it sent. Usage: python3 reqs.py BEFORE AFTER LOAD
import re, sys

def reqs(path):
    pat = r'shopwatch_requests_total\{endpoint="(\w+)"\} (\d+)'
    return {e: int(n) for e, n in re.findall(pat, open(path).read())}

b, a = reqs(sys.argv[1]), reqs(sys.argv[2])
load = {l.split()[0]: int(l.split()[1]) for l in open(sys.argv[3])
        if re.match(r"(cart|checkout|products|search) ", l)}
print(f"{'endpoint':<12}{'counted':>9}{'served':>8}{'missed':>8}")
for ep, name in [("products", "products"), ("search", "search"),
                 ("add_to_cart", "cart"), ("checkout", "checkout")]:
    n = a[ep] - b[ep]
    print(f"{ep:<12}{n:>9}{load[name]:>8}{load[name] - n:>8}")
