#!/bin/bash
PERMLOCKDIR=/var/labtainer/did_param
sudo mkdir -p "$PERMLOCKDIR"
sudo systemctl enable benignclient.service
sudo systemctl restart benignclient.service
