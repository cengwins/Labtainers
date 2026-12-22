#!/bin/bash
# CA bootstrap and OCSP at parameterization.
mkdir -p "$HOME/logs"
cd "$HOME" && nohup ./start_ocsp.sh > "$HOME/logs/start_ocsp.out" 2>&1 &
