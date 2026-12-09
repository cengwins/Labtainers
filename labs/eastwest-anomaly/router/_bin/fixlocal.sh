#!/bin/bash
# router: enable the baseline segmentation service (re-applies on every start) and
# make the responder's isolate helper usable without a password prompt.
# $1 = user password.
PW="$1"
run(){ echo "$PW" | sudo -S bash -c "$1"; }

run "systemctl enable --now labseg.service"
run "chown root:root /etc/sudoers.d/labresponder && chmod 440 /etc/sudoers.d/labresponder"
exit 0
