#!/bin/bash
# admin: IT admin workstation.  Runs the benign generator, which produces the
# normal helpdesk SSH traffic plus the periodic monitoring sweep (the deliberate
# false-positive case the student silences with the detector allowlist).
# $1 = container user password.
PW="$1"
run(){ echo "$PW" | sudo -S bash -c "$1"; }

run "systemctl enable --now benign.service"
exit 0
