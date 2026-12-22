#!/bin/bash
# Lab CA, valid and revoked certs, signed CRL. Generated at start, never committed.
set -euo pipefail

PKI=${PKI:-$HOME/pki}
EXPORT=$PKI/export
LOG_DIR=$HOME/logs
HOST_NAME=shop.lab.test
CRL_DAYS=${CRL_DAYS:-7}
LEAF_DAYS=${LEAF_DAYS:-30}

SERIAL_BASE=$(sed -n 's/^SERIAL_BASE=//p' "$HOME/lab_params.txt" | head -n 1)
case "$SERIAL_BASE" in
    ''|*[!0-9A-Fa-f]*)
        echo "ca_bootstrap: SERIAL_BASE is not a hex number in $HOME/lab_params.txt: '$SERIAL_BASE'" >&2
        exit 1 ;;
esac

mkdir -p "$PKI/ca" "$PKI/leaf" "$PKI/newcerts" "$EXPORT" "$LOG_DIR"
cd "$PKI"

if [ -f ca/ca.crt ]; then
    echo "CA already exists in $PKI, skipping generation"
    exit 0
fi

cat > openssl.cnf <<EOF
[ ca ]
default_ca = lab_ca

[ lab_ca ]
dir               = $PKI
database          = \$dir/ca/index.txt
new_certs_dir     = \$dir/newcerts
serial            = \$dir/ca/serial
crlnumber         = \$dir/ca/crlnumber
certificate       = \$dir/ca/ca.crt
private_key       = \$dir/ca/ca.key
default_md        = sha256
default_days      = $LEAF_DAYS
default_crl_days  = $CRL_DAYS
policy            = policy_any
unique_subject    = no
copy_extensions   = none

[ policy_any ]
commonName        = supplied

[ server_ext ]
basicConstraints  = CA:FALSE
keyUsage          = critical, digitalSignature, keyEncipherment
extendedKeyUsage  = serverAuth
subjectKeyIdentifier   = hash
authorityKeyIdentifier = keyid, issuer
subjectAltName    = DNS:$HOST_NAME
authorityInfoAccess = OCSP;URI:http://172.20.20.20:8888
crlDistributionPoints = URI:http://172.20.20.30:8000/crl.pem

[ v3_ca ]
basicConstraints  = critical, CA:TRUE
keyUsage          = critical, keyCertSign, cRLSign
subjectKeyIdentifier   = hash
authorityKeyIdentifier = keyid:always

[ req ]
distinguished_name = req_dn
prompt             = no

[ req_dn ]
CN = Labtainers TLS Revocation Lab CA
EOF

touch ca/index.txt
echo "$SERIAL_BASE" > ca/serial
echo "$SERIAL_BASE" > ca/crlnumber

openssl req -x509 -newkey rsa:2048 -nodes -days 365 \
    -config openssl.cnf -extensions v3_ca \
    -keyout ca/ca.key -out ca/ca.crt

issue_leaf() {
    local name=$1
    openssl req -newkey rsa:2048 -nodes -keyout "leaf/$name.key" \
        -out "leaf/$name.csr" -subj "/CN=$HOST_NAME"
    openssl ca -batch -config openssl.cnf -extensions server_ext \
        -in "leaf/$name.csr" -out "leaf/$name.crt"
}

issue_leaf legit
issue_leaf rogue

ROGUE_SERIAL=$(openssl x509 -in leaf/rogue.crt -noout -serial | cut -d= -f2)
LEGIT_SERIAL=$(openssl x509 -in leaf/legit.crt -noout -serial | cut -d= -f2)

# Revoke the rogue cert at lab start.
REVOKED_AT=$(date -u +%Y-%m-%dT%H:%M:%SZ)
openssl ca -batch -config openssl.cnf -revoke leaf/rogue.crt \
    -crl_reason keyCompromise
echo "$REVOKED_AT REVOKED serial=$ROGUE_SERIAL (rogue) legit_serial=$LEGIT_SERIAL" >> "$LOG_DIR/ca_events.log"

openssl ca -config openssl.cnf -gencrl -out ca/crl.pem
echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) CRL_ISSUED" >> "$LOG_DIR/ca_events.log"

cp ca/ca.crt ca/crl.pem leaf/legit.crt leaf/legit.key leaf/rogue.crt leaf/rogue.key "$EXPORT/"
cp ca/crl.pem "$EXPORT/crl.pem"
echo "CA bootstrap complete: $(openssl x509 -in ca/ca.crt -noout -subject)"
