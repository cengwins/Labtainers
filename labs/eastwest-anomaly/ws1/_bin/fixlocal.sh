#!/bin/bash
# ws1: compromised workstation (foothold for the user-to-user scenario).
# Runs the normal peer file share and the benign traffic generator so the host
# contributes to the learned baseline before the attack is launched.
# $1 = container user password.
PW="$1"
run(){ echo "$PW" | sudo -S bash -c "$1"; }

run "systemctl enable --now share.service"
run "systemctl enable --now benign.service"
exit 0
