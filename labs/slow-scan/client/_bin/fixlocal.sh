#!/bin/bash
# Called by Labtainers after first-start parameterization.
set -eu

sudo systemctl daemon-reload
sudo systemctl enable slowscan-benign.service
sudo mkdir -p /var/labtainer/did_param
sudo systemctl start slowscan-benign.service
