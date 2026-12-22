#!/bin/bash
# Runs once, after parameterization: start the emulated services and sshd.
PERMLOCKDIR=/var/labtainer/did_param
sudo mkdir -p "$PERMLOCKDIR"
sudo systemctl enable portd.service
sudo systemctl restart portd.service
sudo systemctl enable ssh.service
sudo systemctl restart ssh.service
