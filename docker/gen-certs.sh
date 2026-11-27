#!/bin/sh
set -eu

tls_dir=${1:-"$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)/tls"}
mkdir -p "$tls_dir"
if [ -s "$tls_dir/ca.pem" ] && [ -s "$tls_dir/server.crt" ] && [ -s "$tls_dir/server.key" ]; then
    exit 0
fi

umask 077
work=$(mktemp -d "$tls_dir/.certs.XXXXXXXX")
trap 'rm -rf "$work"' EXIT
trap 'exit 1' HUP INT TERM

cat > "$work/extensions.cnf" <<'CONFIG'
[ca]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash

[server]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature,keyEncipherment
extendedKeyUsage = serverAuth
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
subjectAltName = DNS:localhost,DNS:http,DNS:pg,DNS:redis,DNS:mysql,DNS:kafka,DNS:kafka2,IP:127.0.0.1
CONFIG

# Keep the fixture identity and SANs stable, and generate private keys locally.
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$work/ca.key"
openssl req -new -key "$work/ca.key" -subj '/CN=Keel Driver TCK Test CA' -out "$work/ca.csr"
openssl x509 -req -in "$work/ca.csr" -signkey "$work/ca.key" -sha256 -days 3650 \
    -set_serial 1 -extfile "$work/extensions.cnf" -extensions ca -out "$work/ca.pem"
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$work/server.key"
openssl req -new -key "$work/server.key" -subj '/CN=localhost' -out "$work/server.csr"
openssl x509 -req -in "$work/server.csr" -CA "$work/ca.pem" -CAkey "$work/ca.key" \
    -sha256 -days 3650 -set_serial 2 -extfile "$work/extensions.cnf" -extensions server \
    -out "$work/server.crt"
chmod 644 "$work/ca.pem" "$work/server.crt"
mv "$work/ca.pem" "$work/server.crt" "$work/server.key" "$tls_dir/"
