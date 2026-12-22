#!/bin/bash
sudo sysctl -w net.ipv4.ip_forward=1
sudo mkdir -p /var/log/tlslab
sudo touch /var/log/tlslab/fingerprint.log /var/log/tlslab/detector.log
sudo chmod 1777 /var/log/tlslab
sudo chmod 666 /var/log/tlslab/fingerprint.log /var/log/tlslab/detector.log
sudo iptables -P FORWARD ACCEPT
