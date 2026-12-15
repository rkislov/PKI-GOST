#!/bin/sh
# Point OPENSSL_CONF to an independent, OMAC-capable GOST engine.
set -eu
umask 077
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
openssl req -new -x509 -newkey gost2012_256 -pkeyopt paramset:A -nodes \
  -keyout "$stage/test.key" -out "$stage/expected.pem" -days 1 \
  -subj '/CN=OMAC-Client' -addext extendedKeyUsage=clientAuth
openssl pkcs12 -export -in "$stage/expected.pem" -inkey "$stage/test.key" \
  -keypbe kuznyechik-ctr-acpkm-omac -certpbe kuznyechik-ctr-acpkm-omac \
  -macalg md_gost12_512 -iter 2048 -macsaltlen 8 -passout pass:fixture -out "$stage/client8.pfx"
build=$(CDPATH= cd -- "$1" && pwd)
cd "$root"
unset OPENSSL_CONF OPENSSL_ENGINES
CUS_GOST_OMAC_FIXTURES="$stage" ./packaging/link-gostssl.sh "$build" test \
  -count=1 -run 'TestImportKuznyechikOMAC|TestKuznyechikOMACIntegrity' ./internal/pki ./internal/gostssl
