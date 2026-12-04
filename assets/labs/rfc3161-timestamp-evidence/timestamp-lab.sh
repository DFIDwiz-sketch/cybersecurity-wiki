#!/bin/sh
# Offline controls for RFC 3161. All inputs and private keys are disposable.
set -eu
umask 077
command -v openssl >/dev/null
openssl version
work=$(mktemp -d ./timestamp-lab.XXXXXX)
printf 'Lab files: %s\n' "$work"
cd "$work"

create_root() {
    openssl req -new -x509 -newkey rsa:2048 -noenc -sha256 -days 2 \
        -subj "/CN=$2" -keyout "$1.key" -out "$1.pem" \
        -addext 'basicConstraints=critical,CA:TRUE' \
        -addext 'keyUsage=critical,keyCertSign,cRLSign' >"$1.log" 2>&1
}

create_root root 'Timestamp Lab Root'
create_root other-root 'Unrelated Lab Root'
openssl req -new -newkey rsa:2048 -noenc -subj '/CN=Timestamp Lab TSA' \
    -keyout tsa.key -out tsa.csr >tsa-key.log 2>&1

cat >tsa.ext <<'EXT'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=critical,timeStamping
EXT
openssl x509 -req -in tsa.csr -CA root.pem -CAkey root.key -CAcreateserial \
    -days 2 -sha256 -extfile tsa.ext -out tsa.pem >tsa-cert.log 2>&1

cat >tsa.cnf <<'CONF'
[ tsa ]
default_tsa = lab

[ lab ]
serial = tsa.serial
signer_cert = tsa.pem
signer_key = tsa.key
signer_digest = sha256
default_policy = 1.3.6.1.4.1.32473.1.1
digests = sha256
ess_cert_id_chain = no
ess_cert_id_alg = sha256
CONF

printf '01\n' >tsa.serial
printf 'Approved training manifest version 1\n' >manifest.txt
printf 'Approved training manifest version 2\n' >modified.txt
openssl ts -query -data manifest.txt -sha256 -cert -out original.tsq 2>query.log
openssl ts -query -data manifest.txt -sha256 -cert -out another.tsq 2>second-query.log
openssl ts -reply -config tsa.cnf -queryfile original.tsq -out response.tsr >issue.log 2>&1
openssl ts -reply -in response.tsr -text >response.txt 2>inspect.log

verify_case() {
    name=$1
    expected=$2
    shift 2
    result=REJECTED
    if openssl ts -verify -in response.tsr "$@" >"$name.log" 2>&1; then
        result=VERIFIED
    fi
    printf '%s: %s (expected %s)\n' "$name" "$result" "$expected"
    if [ "$result" != "$expected" ]; then
        cat "$name.log" >&2
        exit 1
    fi
}

verify_case original-request VERIFIED -queryfile original.tsq -CAfile root.pem
verify_case original-bytes VERIFIED -data manifest.txt -CAfile root.pem
verify_case modified-bytes REJECTED -data modified.txt -CAfile root.pem
verify_case mismatched-nonce REJECTED -queryfile another.tsq -CAfile root.pem
verify_case unrelated-root REJECTED -data manifest.txt -CAfile other-root.pem
printf 'Inspect response.txt and the five verification logs in %s\n' "$work"
