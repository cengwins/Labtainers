#!/bin/bash
#
# fixlocal.sh (server) -- runs after parameterization, before rc.local starts
# dnsmasq (waitparam.service is ordered Before=rc-local.service).  Derives the
# server's DHCP pool and the detector thresholds from the per-student
# parameters so nothing is hardcoded to a single instance.
#
# $1 = container user password (for sudo), $2 = container user
PASSWORD=$1
CUSER=$2

LP=/home/$CUSER/lab_params
[ -f "$LP" ] && source "$LP"
: "${POOL_SIZE:=50}"
: "${BENIGN_COUNT:=10}"

# DHCP pool: start at .20 -- below every static container IP (.2/.3/.5/.10) and
# the gateway (.101), so a pool of up to 80 (ending at .99) never collides.
POOL_START=20
POOL_END=$(( POOL_START + POOL_SIZE - 1 ))
echo "$PASSWORD" | sudo -S sed -i \
  "s|^dhcp-range=.*|dhcp-range=192.168.1.${POOL_START},192.168.1.${POOL_END},1h|" \
  /etc/dnsmasq.conf

# Record the instance parameters for the detector (POOL_SIZE drives the
# pool-utilisation feature) and for reference.
cat > /home/$CUSER/lab_defaults <<EOF
POOL_SIZE=$POOL_SIZE
BENIGN_COUNT=$BENIGN_COUNT
EOF

# Derive the detector's three COUNT thresholds from BENIGN_COUNT, scaled to this
# instance -- comfortably above the benign level (at most BENIGN_COUNT slowly
# paced clients) and below the attack burst.  Written here (not chosen by the
# student) so the detector is correctly scaled per instance and alerts out of
# the box.  Same pattern as ATTACK_COUNT and the dnsmasq range above.
MIN_RATE=$(( BENIGN_COUNT + 5 ))
MIN_UNIQUE=$(( BENIGN_COUNT + 3 ))
MIN_NEW=$(( BENIGN_COUNT + 2 ))
cat > /home/$CUSER/detector.conf <<EOF
# detector.conf -- per-window count thresholds for detector.py
# AUTO-GENERATED per instance by fixlocal.sh from BENIGN_COUNT; do not edit.
# (MIN_RATE=BENIGN_COUNT+5, MIN_UNIQUE=BENIGN_COUNT+3, MIN_NEW=BENIGN_COUNT+2)
MIN_RATE=$MIN_RATE
MIN_UNIQUE=$MIN_UNIQUE
MIN_NEW=$MIN_NEW
EOF
exit 0
