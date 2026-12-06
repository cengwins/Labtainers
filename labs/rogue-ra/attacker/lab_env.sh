#!/bin/bash
#
# rogue-ra per-instance environment.
#
# config/parameter.config replaces the __NAME__ tokens below when the lab is
# parameterized for a student.  RAND_REPLACE uses hexadecimal bounds, so each
# value arrives as 0x....  The ${VAR#0x} expansions strip that prefix before
# the value is used as an IPv6 hextet.
#
# Source this file from rc.local or from a shell tool:
#     . /home/ubuntu/lab_env.sh

# Prefix hextets (2001:db8:<L1A>:<L1B>::/64 and 2001:db8:<L2A>:<L2B>::/64)
L1A=__L1A__
L1B=__L1B__
L2A=__L2A__
L2B=__L2B__

# Host interface identifiers (the low 64 bits of each global address)
VICTIM_IID=__VICTIM_IID__
MONITOR_IID=__MONITOR_IID__
ATTACKER_IID=__ATTACKER_IID__
SERVER_IID=__SERVER_IID__

# Values for the optional rogue-router/redirect attack variant
FAKE_A=__FAKE_A__
FAKE_B=__FAKE_B__
FAKE_DNS_IID=__FAKE_DNS_IID__

LAN1_PREFIX="2001:db8:${L1A#0x}:${L1B#0x}"
LAN2_PREFIX="2001:db8:${L2A#0x}:${L2B#0x}"

# The router MAC is fixed in config/start.config, so its EUI-64 link-local
# address is deterministic.  The attack and the defense both target it.
ROUTER_MAC="aa:bb:cc:00:00:01"
ROUTER_LL="fe80::a8bb:ccff:fe00:1"

ROUTER_LAN6="${LAN1_PREFIX}::1"
ROUTER_SRV6="${LAN2_PREFIX}::1"
VICTIM6="${LAN1_PREFIX}::${VICTIM_IID#0x}"
MONITOR6="${LAN1_PREFIX}::${MONITOR_IID#0x}"
ATTACKER6="${LAN1_PREFIX}::${ATTACKER_IID#0x}"
SERVER6="${LAN2_PREFIX}::${SERVER_IID#0x}"

FAKE_PREFIX="2001:db8:${FAKE_A#0x}:${FAKE_B#0x}"
FAKE_DNS6="${LAN1_PREFIX}::${FAKE_DNS_IID#0x}"

# Benign services
SERVER_NAME="server.rogue-ra.test"
HTTP_PORT=8080
DNS_PORT=53
