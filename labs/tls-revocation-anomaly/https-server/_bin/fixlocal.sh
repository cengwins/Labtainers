#!/bin/bash
# Start legit (4433) and rogue (4444) servers.
mkdir -p "$HOME/logs"
cd "$HOME" && nohup python3 https_server.py > "$HOME/logs/https_server.out" 2>&1 &
