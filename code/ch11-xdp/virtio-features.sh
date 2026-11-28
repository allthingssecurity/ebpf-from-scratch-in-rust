#!/bin/sh
# Print the virtio feature bits the guest driver negotiated for ens4, and
# the ones virtio_net checks before it accepts a native XDP program.
f=$(cat /sys/class/net/ens4/device/features)
bit() { echo "$f" | cut -c$(($1 + 1)); }
for pair in 2:CTRL_GUEST_OFFLOADS 7:GUEST_TSO4 15:MRG_RXBUF \
            27:ANY_LAYOUT 32:VERSION_1; do
  printf "bit %2s %-20s %s\n" "${pair%%:*}" "${pair#*:}" "$(bit ${pair%%:*})"
done
