#!/bin/sh
set -eu

if [ "$#" -lt 2 ]; then
  echo "Usage: $0 GOSTSSL_BUILD_DIRECTORY GO_COMMAND [GO_ARGUMENTS...]" >&2
  exit 2
fi
build=$(CDPATH= cd -- "$1" && pwd)
shift
provider="$build/provider"
openssl="$build/openssl/install"
export CGO_ENABLED=1
export CGO_CFLAGS="${CGO_CFLAGS:-} -I$openssl/include"
hidden=""
if [ "$(go env GOOS)" = linux ]; then
  # Keep the application copy out of the symbol lookup scope of GTK modules.
  packaging=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
  hidden="-Wl,--version-script=$packaging/gostssl-symbols.map"
fi
export CGO_LDFLAGS="$provider/libgostprov.a $provider/libgost_core.a $provider/libgosthash.a $provider/libgosthash2012.a $provider/libgost89.a $provider/libgosttls12additional.a $provider/libgost_err.a $provider/libprov/libprov.a $openssl/lib/libcrypto.a $hidden ${CGO_LDFLAGS:-}"
command=$1
shift
exec go "$command" -tags gostssl "$@"
