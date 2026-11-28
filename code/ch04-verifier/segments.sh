#!/bin/sh
# What shop-load's requests look like on the wire: the first data segments
# of a few connections to port 80 (PSH set), with their payload.
sudo timeout 6 tcpdump -l -i lo -nn -c 6 -A \
  'tcp dst port 80 and tcp[tcpflags] & tcp-push != 0' 2>/dev/null &
sleep 1
shop-load 127.0.0.1:80 2 1 >/dev/null
wait
