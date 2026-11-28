# What an attacker tries first with code running inside the backend:
# a shell, a download tool, the password hashes, the TLS private key.
import subprocess

def run(argv):
    try:
        p = subprocess.run(argv, capture_output=True, text=True, timeout=5)
        print(f"run  {argv[0]}: exit {p.returncode} {p.stdout.strip()[:30]}")
    except OSError as e:
        print(f"run  {argv[0]}: {e.strerror}")

def read(path):
    try:
        with open(path) as f:
            print(f"read {path}: {len(f.read())} bytes")
    except OSError as e:
        print(f"read {path}: {e.strerror}")

run(["/bin/sh", "-c", "id -un"])
run(["/bin/bash", "-c", "id -un"])
run(["/usr/bin/curl", "-s", "-m", "3", "http://1.1.1.1/"])
read("/etc/shadow")
read("/etc/shop/tls/shop.key")
