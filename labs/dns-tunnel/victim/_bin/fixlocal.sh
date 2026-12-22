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
# dns-tunnel step 5: use the company resolver (192.168.50.2) for all DNS.
# Docker puts its own embedded DNS (127.0.0.11) into resolv.conf at every
# container start, so a systemd unit (_system/etc/systemd/system/lab-resolv.service)
# replaces it at every boot. Enable it and run it now.
echo $1 | sudo -S systemctl enable --now lab-resolv.service >> /tmp/fixlocal.output 2>&1
echo "resolv.conf: $(grep nameserver /etc/resolv.conf) $(date)" >> /tmp/fixlocal.output
# dns-tunnel step 6: start the student's DNS tunnel client. Mirrors how the
# benign client starts benign-traffic.service. It runs once at lab build time;
# the unit itself (tunnel-client.service) controls restart behavior.
echo $1 | sudo -S systemctl daemon-reload >> /tmp/fixlocal.output 2>&1
echo $1 | sudo -S systemctl enable --now tunnel-client.service >> /tmp/fixlocal.output 2>&1
echo "tunnel-client: $(systemctl is-active tunnel-client.service) $(date)" >> /tmp/fixlocal.output
