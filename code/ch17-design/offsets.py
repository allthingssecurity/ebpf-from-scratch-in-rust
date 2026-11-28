# Prints Rust constants with the byte offsets of kernel struct fields, read
# from the running kernel's BTF (bpftool's JSON dump). Fields inside
# anonymous unions and structs are found too (struct file's f_path is one).
# Usage: bpftool -j btf dump file /sys/kernel/btf/vmlinux | \
#          python3 offsets.py file.f_mode file.f_path task_struct.tgid ...
import json, sys

types = json.load(sys.stdin)["types"]
by_id = {t["id"]: t for t in types}
structs = {t["name"]: t for t in types if t["kind"] == "STRUCT"}

def find(t, field, base=0):
    for m in t.get("members", []):
        off = base + m["bits_offset"] // 8
        if m["name"] == field:
            return off
        inner = by_id.get(m["type_id"], {})
        if m["name"] == "(anon)" and inner.get("kind") in ("STRUCT", "UNION"):
            hit = find(inner, field, off)
            if hit is not None:
                return hit
    return None

print("// Byte offsets of the kernel fields we read, written by gen-offsets.sh")
print("// from this kernel's BTF. Rust has no CO-RE relocations yet, so a")
print("// different kernel needs this file regenerated.")
for arg in sys.argv[1:]:
    s, f = arg.split(".")
    off = find(structs[s], f)
    name = {"task_struct": "task"}.get(s, s).upper() + "_" + f.upper()
    print(f"pub const {name}: usize = {off};")
