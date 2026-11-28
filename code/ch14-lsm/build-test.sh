#!/bin/sh
# (b) cargo build of evilcrate in its own cgroup, under warden.
# Usage: ./build-test.sh report|block
set -e
cd "$(dirname "$0")"
MODE=${1:?usage: build-test.sh report|block}
sed "s/MODE/$MODE/" policy-build.txt >/tmp/ch14-policy-build.txt
cat policy-honey.txt >>/tmp/ch14-policy-build.txt
log=$(mktemp)
sudo timeout 120 ../target/release/warden /tmp/ch14-policy-build.txt 40 >"$log" &
until grep -q watching "$log"; do sleep 0.1; done
# Its own target folder: never `cargo clean` the book's shared one.
rm -rf /srv/ch14/evil-target
sudo systemd-run -q --scope --slice=ch14-build.slice --uid="$(id -u)" \
  --gid="$(id -g)" env HOME=/srv/ch14/home CARGO_HOME="$HOME/.cargo" \
  RUSTUP_HOME="$HOME/.rustup" PATH="$PATH" \
  CARGO_TARGET_DIR=/srv/ch14/evil-target \
  cargo build --offline --manifest-path evilcrate/Cargo.toml 2>&1
sleep 1
sudo pkill -INT -f 'target/release/warden /tmp/ch14-policy-build' || true
wait || true
echo "--- warden's log:"; cat "$log"; rm -f "$log"
