# Turns two scrapes of shopwatch into the cost of one request per endpoint.
# Usage: python3 cost.py BEFORE AFTER CG_BEFORE CG_AFTER LOAD_OUTPUT
import re, sys

def scrape(path):
    m = {}
    for line in open(path):
        hit = re.match(r'(\w+)\{endpoint="(\w+)"\} (\d+)', line)
        if hit:
            m[(hit[1], hit[2])] = int(hit[3])
        elif line.startswith("shopwatch_vcpu_hour_dollars"):
            m["price"] = float(line.split()[1])
    return m

def cgroups(path):
    return {l.split()[0].split("/")[-1]: int(l.split()[1]) for l in open(path)}

b, a = scrape(sys.argv[1]), scrape(sys.argv[2])
cb, ca = cgroups(sys.argv[3]), cgroups(sys.argv[4])
def d(m, ep):
    k = (f"shopwatch_{m}_total", ep)
    return a[k] - b[k]
load = {l.split()[0]: int(l.split()[1]) for l in open(sys.argv[5])
        if re.match(r"(cart|checkout|products|search) ", l)}
names = {"add_to_cart": "cart"}
per_ns = a["price"] / 3600e9  # dollars per vCPU-nanosecond

print(f"{'endpoint':<12}{'reqs':>6}{'load':>6}{'ms/req':>8}{'cpu us':>9}"
      f"{'disk B':>8}{'tx B':>7}{'rx B':>7}{'$/M req':>9}")
charged = 0
for ep in ["other", "products", "search", "add_to_cart", "checkout"]:
    n = d("requests", ep)
    if n == 0:
        continue
    cpu = d("cpu_ns", ep)
    charged += cpu
    print(f"{ep:<12}{n:>6}{load.get(names.get(ep, ep), 0):>6}"
          f"{d('latency_ns', ep) / n / 1e6:>8.2f}{cpu / n / 1e3:>9.0f}"
          f"{d('disk_bytes', ep) / n:>8.0f}{d('net_tx_bytes', ep) / n:>7.0f}"
          f"{d('net_rx_bytes', ep) / n:>7.0f}{cpu / n * per_ns * 1e6:>9.4f}")
print(f"outside any request: disk {d('disk_bytes', 'none')} B, "
      f"tx {d('net_tx_bytes', 'none')} B, rx {d('net_rx_bytes', 'none')} B")
used = {g: (ca[g] - cb[g]) * 1000 for g in ca}  # ns
be = used["shop-backend.service"]
print(f"CPU charged to requests {charged / 1e9:.3f} s; shop-backend cgroup "
      f"{be / 1e9:.3f} s ({100 * charged / be:.0f}%)")
total = sum(load.values())
whole = sum(used.values())
print(f"per request, all {total}: backend {be / total / 1e3:.0f} us, nginx "
      f"{used['nginx.service'] / total / 1e3:.0f} us, payment "
      f"{used['shop-payment.service'] / total / 1e3:.0f} us; "
      f"$/M req (all three) {whole / total * per_ns * 1e6:.4f}")
