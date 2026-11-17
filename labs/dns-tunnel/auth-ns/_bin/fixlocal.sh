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
# dns-tunnel step 4: start BIND (named) as the authoritative server for the
# benign zones. The config files come from _system/ (etc/bind, var/named).
LOG=/tmp/fixlocal.output
echo "auth-ns fixlocal start $(date)" >> $LOG
# named runs as user "bind": it must be able to read its config and zone files
echo $1 | sudo -S chown -R root:bind /etc/bind /var/named
echo $1 | sudo -S chmod 2755 /etc/bind /var/named
echo $1 | sudo -S chmod 644 /etc/bind/named.conf.options /etc/bind/named.conf.local /var/named/*.zone
# check the config and every zone before starting, keep the output for debugging
sudo named-checkconf -z >> $LOG 2>&1
# enable so named also starts again when the lab is restarted (fixlocal runs only once)
sudo systemctl enable named >> $LOG 2>&1
sudo systemctl restart named >> $LOG 2>&1
sudo systemctl is-active named >> $LOG 2>&1
echo "auth-ns fixlocal done $(date)" >> $LOG
