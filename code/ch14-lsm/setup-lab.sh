#!/bin/sh
# Plant the fake secrets and the workspaces the chapter's tests use, all
# under /srv/ch14, and create the cgroups (systemd slices) we scope to.
# Nothing here touches a real key.
set -e
U=$(id -un)
sudo install -d -o "$U" /srv/ch14 /srv/ch14/home /srv/ch14/agent-ws
install -d -m 700 /srv/ch14/home/.ssh /srv/ch14/home/.aws
printf -- '-----BEGIN OPENSSH PRIVATE KEY-----\nfake, planted by setup-lab.sh\n-----END OPENSSH PRIVATE KEY-----\n' \
  > /srv/ch14/home/.ssh/id_ed25519
printf '[default]\naws_access_key_id = AKIAEXAMPLEFAKE0000\naws_secret_access_key = fake/planted/by/setup-lab\n' \
  > /srv/ch14/home/.aws/credentials
chmod 600 /srv/ch14/home/.ssh/id_ed25519 /srv/ch14/home/.aws/credentials
# The attacker script must be readable by the shop's user, which can't
# look into our home directory.
install -m 644 "$(dirname "$0")/attacker.py" /srv/ch14/
# systemd creates a slice's cgroup only once something runs in it, so a
# sleeping placeholder holds each one open: we need the cgroup's path (and
# id) before the build or the agent starts.
for s in ch14-build ch14-agent; do
  systemctl is-active -q $s-hold || sudo systemd-run -q --unit=$s-hold \
    --slice=$s.slice sleep infinity
done
# A dash in a slice name means nesting: ch14-build.slice lives in ch14.slice.
ls -d /sys/fs/cgroup/ch14.slice/ch14-*.slice
find /srv/ch14 -type f | sort
