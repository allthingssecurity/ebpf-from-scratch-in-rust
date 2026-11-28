# The five execsnoops, one per line: a label and the command (sourced by the
# measuring scripts; paths relative to code/ch08-languages).
TOOLS="aya:../target/release/execsnoop
c:c/execsnoop-c
libbpf-rs:../target/release/execsnoop-rs
go:go/execsnoop-go
bcc:python3 python/execsnoop.py"
