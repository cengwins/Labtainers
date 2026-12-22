#!/bin/bash
# pktlen-covert: the monitor must be the ONLY path between NET_A and NET_B
# -- that is what makes its "defense" (selective length normalization)
# meaningful instead of being a no-op the kernel bypasses by forwarding
# packets on its own. Some of this image's installed packages (e.g.
# dnsmasq/openvpn) leave net.ipv4.ip_forward enabled by default, so this
# must be set explicitly and is not just a formality.
echo 0 > /proc/sys/net/ipv4/ip_forward 2>/dev/null || true
for f in /proc/sys/net/ipv4/conf/*/forwarding; do
    echo 0 > "$f" 2>/dev/null || true
done

mkdir -p /home/monitor/.local
chown -R monitor:monitor /home/monitor/.local
chmod -R 775 /home/monitor/.local
exit 0
