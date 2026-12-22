#!/bin/bash
PERMLOCKDIR=/var/labtainer/did_param
sudo mkdir -p "$PERMLOCKDIR"
sudo systemctl enable healthcheck.service
sudo systemctl restart healthcheck.service
