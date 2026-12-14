#!/bin/sh
set -eu

if [ "$#" -ne 1 ]; then
  echo "Usage: $0 OUTPUT_DIRECTORY" >&2
  exit 2
fi

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
certificates="$root/internal/pki/catalog"
install -d "$1"
for certificate in "$certificates"/*.cer; do
  name=${certificate##*/}
  name=${name%.cer}
  install -m644 "$certificate" "$1/$name.der"
  openssl x509 -inform DER -in "$certificate" -outform PEM -out "$1/$name.pem"
  chmod 0644 "$1/$name.pem"
done
install -m644 "$certificates/PROVENANCE.md" "$1/README.md"
