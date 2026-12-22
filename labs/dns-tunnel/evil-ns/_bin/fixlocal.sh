#!/bin/bash
#
#  This script will be run after parameterization has completed, e.g., 
#  use this to compile source code that has been parameterized.
#  The container user password will be passed as the first argument,
#  (the user ID is the second parameter)
#  If this script is to use sudo and the sudoers for the lab
#  does not permit nopassword, then use:
#  echo $1 | sudo -S the-command
#
#  If you issue commands herein to start services, and those services
#  have unit files prescribing their being started after the
#  waitparam.service, then first create the flag directory that
#  waitparam sleeps on:
#
#   PERMLOCKDIR=/var/labtainer/did_param
#   echo $1 | sudo -S mkdir -p "$PERMLOCKDIR"

# dns-tunnel step 4: start BIND (named) as the authority for the case zone.
# The lab sudoers requires a password, so the FIRST sudo must prime the
# credential cache with "echo $1 | sudo -S" (as auth-ns/resolver do); after
# that, bare sudo reuses the cached credential. A bare sudo first would prompt
# for a password on stdin, fail, and (with set -e) abort before named starts.
LOG=/tmp/fixlocal.output
echo "evil-ns fixlocal start $(date)" >> $LOG
# named runs as user "bind": it must be able to traverse the dirs and read the files
echo $1 | sudo -S chown -R root:bind /etc/bind /var/named
echo $1 | sudo -S chmod 2755 /etc/bind /var/named
echo $1 | sudo -S chmod 644 /etc/bind/named.conf.options /etc/bind/named.conf.local /var/named/*.zone
sudo named-checkconf -z >> $LOG 2>&1
# enable so named also starts again when the lab is restarted (fixlocal runs only once)
sudo systemctl enable named >> $LOG 2>&1
sudo systemctl restart named >> $LOG 2>&1
sudo systemctl is-active named >> $LOG 2>&1
echo "evil-ns fixlocal done $(date)" >> $LOG
# dns-tunnel step 6: start the student's DNS tunnel server. See the port-53
# notes in tunnel-server.service; the unit controls restart behavior.
sudo systemctl daemon-reload >> $LOG 2>&1
sudo systemctl enable --now tunnel-server.service >> $LOG 2>&1
echo "tunnel-server: $(systemctl is-active tunnel-server.service) $(date)" >> $LOG
