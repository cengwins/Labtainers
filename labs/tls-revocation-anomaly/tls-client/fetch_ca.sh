#!/bin/bash
# Fetch lab CA cert, retry until served. Same copy is used by revocation-ids.
CERT_DIR="$HOME/certs"
mkdir -p "$CERT_DIR"
until curl -fsS -o "$CERT_DIR/ca.crt.tmp" http://172.20.20.20:8080/ca.crt; do
    sleep 3
done
mv "$CERT_DIR/ca.crt.tmp" "$CERT_DIR/ca.crt"
echo "CA certificate installed in $CERT_DIR/ca.crt"
