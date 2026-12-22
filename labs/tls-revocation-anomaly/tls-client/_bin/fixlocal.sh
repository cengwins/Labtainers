#!/bin/bash
# Fetch CA cert at parameterization.
mkdir -p "$HOME/logs"
cd "$HOME" && nohup ./fetch_ca.sh > "$HOME/logs/fetch_ca.log" 2>&1 &
