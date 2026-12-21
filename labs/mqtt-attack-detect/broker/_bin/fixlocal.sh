#!/bin/bash
#  Runs after parameterization. $1 = container user password, $2 = uid.

sudo mkdir -p /var/log/mosquitto /var/lib/mosquitto
sudo chown mosquitto:mosquitto /var/log/mosquitto /var/lib/mosquitto 2>/dev/null || true
echo $1 | sudo -S systemctl enable mosquitto 2>/dev/null
echo $1 | sudo -S systemctl restart mosquitto 2>/dev/null
