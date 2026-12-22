#!/bin/bash
# pktlen-covert: sender's subnet (NET_A) has no direct route to the
# receiver's subnet (NET_B) -- that is the point of the lab topology, the
# monitor is the only path between them. This adds the one static route
# needed to reach the monitor as next hop; it does NOT touch the default
# route, so normal host/internet connectivity is unaffected.
route add -net 172.26.0.0/24 gw 172.25.0.1 2>/dev/null || true
exit 0
