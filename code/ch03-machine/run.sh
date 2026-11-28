#!/bin/sh
# Chapter 3's experiments. Writes everything the chapter quotes to out/.
#  1. what tcpdump compiles "tcp port 443" into (classic BPF)
#  2. our eBPF version as bytes, and a broken one the verifier rejects
#  3. the filter on a live socket while the shop is under load
#  4. our interpreter against the kernel, packet by packet, on a capture
# Usage: run.sh        all four
#        run.sh vm     only step 4, on the capture step 3 left behind
set -e
cd "$(dirname "$0")"
./build.sh >/dev/null
bin=../target/release
BPFTOOL=/usr/local/sbin/bpftool
mkdir -p out
O=out

# 4. Kernel (BPF_PROG_TEST_RUN) against our interpreter, on the capture.
vm_check() {
  echo "\$ ./ebpfvm --broken"
  $bin/ebpfvm --broken
  for port in 443 80 8080; do
    echo "\$ sudo ./ebpfvm /tmp/shop.pcap $port"
    sudo $bin/ebpfvm /tmp/shop.pcap $port
    echo "\$ tcpdump -r /tmp/shop.pcap -nn tcp port $port | wc -l"
    tcpdump -r /tmp/shop.pcap -nn "tcp port $port" 2>/dev/null | wc -l
  done
}
if [ "$1" = vm ]; then
  vm_check >$O/ch03-vm.txt 2>&1
  exit
fi

{ echo '$ sudo tcpdump -d -i ens4 tcp port 443'
  sudo tcpdump -d -i ens4 'tcp port 443'
  echo '$ sudo tcpdump -dd -i ens4 tcp port 443'
  sudo tcpdump -dd -i ens4 'tcp port 443'; } >$O/ch03-tcpdump-d.txt 2>&1

$bin/sockfilter --dump 443 >$O/ch03-dump.txt
sudo $bin/sockfilter --broken >$O/ch03-broken.txt 2>&1 || true

# 3. Port 443 on a live socket. shop-load speaks plain HTTP to port 80; the
# 443 traffic comes from 50 curl requests over TLS, so the filter must keep
# exactly the curl packets and none of the load generator's.
sudo $bin/sockfilter 443 25 >$O/sf.tmp 2>&1 &
until grep -q counting $O/sf.tmp; do sleep 0.1; done
# tcpdump drops root before it opens the file, and Ubuntu won't let it
# overwrite a file in /tmp that another user owns: start from a clean slate.
sudo rm -f /tmp/shop.pcap
sudo tcpdump -i lo -nn -s 128 -w /tmp/shop.pcap 2>$O/tcpdump-all.tmp &
sudo tcpdump -i lo -nn -w /dev/null 'tcp port 443' 2>$O/tcpdump-443.tmp &
sleep 2
shop-load 127.0.0.1:80 15 4 >$O/load.tmp &
load=$!
for i in $(seq 50); do curl -sk -o /dev/null https://127.0.0.1/products; done
{ echo '$ sudo bpftool prog show name port_filter'
  sudo $BPFTOOL prog show name port_filter
  echo '$ sudo bpftool prog dump xlated name port_filter'
  sudo $BPFTOOL prog dump xlated name port_filter; } >$O/ch03-bpftool.txt
wait $load
sleep 2
sudo pkill -INT -x tcpdump || true
wait   # for both tcpdumps and sockfilter
{ cat $O/sf.tmp
  echo "--- tcpdump -i lo 'tcp port 443', same period:"
  grep -E 'captured|received|dropped' $O/tcpdump-443.tmp
  echo "--- tcpdump -i lo (everything, -s 128 -w /tmp/shop.pcap):"
  grep -E 'captured|received|dropped' $O/tcpdump-all.tmp
  echo "--- shop-load 127.0.0.1:80 15 4, meanwhile:"
  cat $O/load.tmp; } >$O/ch03-live-443.txt

vm_check >$O/ch03-vm.txt 2>&1
rm -f $O/*.tmp
ls -l /tmp/shop.pcap
