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

#
# dns-tunnel step 5: start BIND (named) as the recursive resolver for the LAN,
# with query logging to /var/log/named/queries.log.
LOG=/tmp/fixlocal.output
echo "resolver fixlocal start $(date)" >> $LOG
# named runs as user "bind": it must read its config and write its logs
echo $1 | sudo -S chown -R root:bind /etc/bind
echo $1 | sudo -S chmod 2755 /etc/bind
echo $1 | sudo -S chmod 644 /etc/bind/named.conf.options /etc/bind/named.conf.local /etc/bind/db.lab-root
echo $1 | sudo -S mkdir -p /var/log/named
echo $1 | sudo -S chown bind:bind /var/log/named
echo $1 | sudo -S chmod 755 /var/log/named
# the resolver answers DNS only; it must not route LAN packets to the WAN
# (otherwise a client could skip DNS and talk to the name servers directly).
# A systemd unit sets the rule, so it is applied again after a lab restart.
sudo systemctl enable --now no-forward.service >> $LOG 2>&1
# the resolver itself also uses its own named (unit rewrites resolv.conf at every boot)
sudo systemctl enable --now lab-resolv.service >> $LOG 2>&1
sudo named-checkconf -z >> $LOG 2>&1
# enable so named also starts again when the lab is restarted (fixlocal runs only once)
sudo systemctl enable named >> $LOG 2>&1
sudo systemctl restart named >> $LOG 2>&1
sudo systemctl is-active named >> $LOG 2>&1
echo "resolver fixlocal done $(date)" >> $LOG
