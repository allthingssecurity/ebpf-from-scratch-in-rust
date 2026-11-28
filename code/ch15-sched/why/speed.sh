#!/bin/sh
# How fast is the machine right now? One stress-ng worker on CPU 0 for
# 5 s, nothing else running; prints bogo ops per second (real time).
taskset -c 0 stress-ng --cpu 1 --cpu-method int64 -t 5 --metrics-brief 2>&1 |
  awk '/metrc/ && $4 == "cpu" {print "speed int64 bogo-ops/s:", $(NF-1)}'
