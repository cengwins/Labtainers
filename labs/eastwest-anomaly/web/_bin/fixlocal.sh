#!/bin/bash
# web: internet-facing web server, compromised (foothold for the server-to-server
# scenario).  Runs the benign generator so its normal web->app API traffic is part
# of the learned baseline.
# $1 = container user password.
PW="$1"
run(){ echo "$PW" | sudo -S bash -c "$1"; }

run "systemctl enable --now benign.service"
exit 0
