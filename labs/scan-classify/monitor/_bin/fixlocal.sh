#!/bin/bash
# Runs once, after parameterization: build the individualised offline capture,
# then remove its parameters so the answer cannot be read from the container.
PERMLOCKDIR=/var/labtainer/did_param
sudo mkdir -p "$PERMLOCKDIR"
mkdir -p $HOME/offline
python3 /usr/local/lib/scanlab/gen_offline.py --conf /etc/scanlab/offline.conf \
        --out $HOME/offline/traffic.pcap > /tmp/gen_offline.log 2>&1
sudo rm -f /etc/scanlab/offline.conf
