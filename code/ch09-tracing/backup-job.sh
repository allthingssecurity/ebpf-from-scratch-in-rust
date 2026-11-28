#!/bin/sh
# The "nightly backup" that ruins checkout: writes a big file and syncs it,
# again and again, for SECONDS.  Usage: ./backup-job.sh [SECONDS] [MB]
end=$(( $(date +%s) + ${1:-30} ))
while [ "$(date +%s)" -lt "$end" ]; do
  dd if=/dev/zero of=/var/tmp/backup.img bs=1M count="${2:-256}" \
     conv=fsync status=none
done
rm -f /var/tmp/backup.img
