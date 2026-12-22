#!/bin/sh
set -eu
# ParameterParser has populated /etc/synflood-lab.json before this hook.
sudo systemctl restart synflood-web.service

