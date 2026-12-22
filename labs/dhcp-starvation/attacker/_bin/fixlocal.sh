#!/bin/bash
#
# fixlocal.sh (attacker) -- runs after parameterization.  Derives the attack cap
# (how many forged clients to attempt) from the per-student parameters:
#   ATTACK_COUNT = POOL_SIZE - BENIGN_COUNT + margin
# i.e. enough to drain the addresses left after the benign baseline, plus slack.
#
# $1 = container user password, $2 = container user
CUSER=$2

LP=/home/$CUSER/lab_params
[ -f "$LP" ] && source "$LP"
: "${POOL_SIZE:=50}"
: "${BENIGN_COUNT:=10}"
MARGIN=5

cat > /home/$CUSER/lab_defaults <<EOF
POOL_SIZE=$POOL_SIZE
BENIGN_COUNT=$BENIGN_COUNT
ATTACK_COUNT=$(( POOL_SIZE - BENIGN_COUNT + MARGIN ))
EOF
exit 0
