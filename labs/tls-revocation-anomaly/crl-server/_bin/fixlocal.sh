#!/bin/bash
# CRL publisher at parameterization.
mkdir -p "$HOME/logs"
cd "$HOME" && nohup python3 crl_publisher.py > "$HOME/logs/crl_server.out" 2>&1 &
