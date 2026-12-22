#!/bin/bash
# The monitor receives mirrored copies of other hosts' packets: it must never
# route them back into the network.
sysctl -qw net.ipv4.ip_forward=0
for f in /proc/sys/net/ipv4/conf/*/rp_filter; do echo 0 > $f; done
