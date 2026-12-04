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

if [ ! -f /home/ubuntu/proxy.crt ]; then
    # [STANDARD] Self-signed X.509 cert (RSA-2048, 365 days) for offline lab TLS 1.3
    openssl req -x509 -newkey rsa:2048 -nodes \
        -keyout /home/ubuntu/proxy.key \
        -out /home/ubuntu/proxy.crt \
        -days 365 \
        -subj "/CN=192.168.10.2" >/dev/null 2>&1
fi

chmod +x /home/ubuntu/proxy.py
nohup python3 /home/ubuntu/proxy.py > /home/ubuntu/proxy.log 2>&1 &