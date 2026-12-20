#!/bin/bash
#
# fixlocal.sh (client) -- runs after parameterization.  Exposes the per-student
# benign client count to traffic_gen.py via lab_defaults.
#
# $1 = container user password, $2 = container user
CUSER=$2

LP=/home/$CUSER/lab_params
[ -f "$LP" ] && source "$LP"
: "${BENIGN_COUNT:=10}"

cat > /home/$CUSER/lab_defaults <<EOF
BENIGN_COUNT=$BENIGN_COUNT
EOF
exit 0
