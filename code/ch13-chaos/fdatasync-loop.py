# Calls fdatasync() N times on CPU C and counts the errors it gets back.
# Usage: python3 fdatasync-loop.py N CPU FILE
import os, sys
n, cpu, path = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3]
os.sched_setaffinity(0, {cpu})
fd = os.open(path, os.O_WRONLY | os.O_CREAT, 0o644)
errors = {}
for i in range(n):
    os.write(fd, b"x")
    try:
        os.fdatasync(fd)
    except OSError as e:
        errors[e.strerror] = errors.get(e.strerror, 0) + 1
print(f"cpu {cpu}: {n} fdatasync calls, errors: {errors}")
