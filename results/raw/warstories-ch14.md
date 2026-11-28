# War stories, chapter 14

## 1. A slice has no cgroup until something runs in it

`systemctl start ch14-build.slice` succeeded, but /sys/fs/cgroup had no
ch14-build.slice directory, so the loader could not take its inode (the
cgroup id) before the build started. systemd realizes a slice's cgroup only
when a unit inside it needs it. Fix: setup-lab.sh starts a placeholder
`systemd-run --unit=ch14-build-hold --slice=ch14-build.slice sleep infinity`.

## 2. A dash in a slice name means nesting

After the fix the directory still wasn't at /sys/fs/cgroup/ch14-build.slice:
systemd reads "ch14-build.slice" as a child of "ch14.slice", so the cgroup is
/sys/fs/cgroup/ch14.slice/ch14-build.slice (`ls -d` in setup-lab.sh).

## 3. The attacker as the shop's user printed nothing

First shop-attack.sh run (results/raw/ch14-shop-attack-first.txt): the run
as `--uid=shop` printed no output at all. systemd-run's WorkingDirectory was
the author's home directory, which the shop user can't enter, and
python3 could not open attacker.py there. Fix: setup-lab.sh copies the
script to /srv/ch14.

## 4. DAC answers first: no LSM event for EACCES

As uid shop, /etc/shadow and the TLS key failed with "Permission denied"
and warden logged nothing; as root they failed with "Operation not
permitted" and warden logged both. The file_open hook runs only after the
permission checks pass.

## 5. Rules must be resolved like the kernel resolves paths

bpf_d_path reports /usr/bin/dash for an exec of /bin/sh (Ubuntu: /bin ->
usr/bin, sh -> dash). The loader canonicalizes every rule and prints
`rule /bin/sh -> /usr/bin/dash`.

## 6. Writes outside the workspace nobody would list in advance

First agent run (report mode, `cargo test`): warnings for
~/.cargo/.package-cache, /tmp/cc*.res and /tmp/cc*.cdtor.* (gcc driven by
rustc to link), /tmp/rustdoctest*/, `pipe:[1551968]` (a pipe opened again
through /proc), /dev/tty (bash). results/raw/ch14-agent-cargo-report.txt.

## 7. The systemd job's cgroup was gone before user space looked

The loader resolved cgroup ids to paths by walking /sys/fs/cgroup. For the
login session it worked; for `nightly-deploy.service` and the build's
run-*.scope it printed "cgroup 21418 (gone)": the unit had finished and its
cgroup was removed within the loader's 50 ms poll. Fix: read
task->cgroups->dfl_cgrp->kn->name in the kernel during the hook (four more
BTF offsets).

## 8. comm of a refused exec

A refused exec keeps the forked child's old name: `python3(23742)` tried to
become dash. Under the strict policy the refused process is `(python3)`,
systemd's name for a forked child before exec.

## 9. bpf_d_path accepted a pointer computed with a fixed offset

`file.add(FILE_F_PATH)` (64) passed to bpf_d_path loaded without complaint:
the verifier follows the BTF type of `file` and accepts the address of the
`struct path` member inside an anonymous union. (No war, but worth knowing
that it works from Rust without CO-RE.)
