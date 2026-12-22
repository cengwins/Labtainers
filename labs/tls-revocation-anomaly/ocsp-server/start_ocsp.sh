#!/bin/bash
# Publish PKI on 8080, run OCSP on 8888.
PKI=$HOME/pki
LOG=$HOME/logs
mkdir -p "$LOG"

"$HOME/ca_bootstrap.sh" >> "$LOG/ca_bootstrap.log" 2>&1

(cd "$PKI/export" && nohup python3 -m http.server 8080 --bind 0.0.0.0 \
    > "$LOG/export_http.log" 2>&1 &)

cd "$PKI"
nohup openssl ocsp -index ca/index.txt -port 8888 -ignore_err \
    -rsigner ca/ca.crt -rkey ca/ca.key -CA ca/ca.crt -nmin 60 \
    > "$LOG/ocsp_responder.log" 2>&1 &
echo "ocsp-server ready" >> "$LOG/ocsp_status.log"
