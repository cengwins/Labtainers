#!/bin/bash
#  Runs after parameterization. $1 = container user password, $2 = uid.

echo "$1" | sudo -S mkdir -p /var/labresult
echo "$1" | sudo -S chmod 777 /var/labresult
echo $1 | sudo -S systemctl enable --now mqtt-operator.service
