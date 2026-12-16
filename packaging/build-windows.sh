#!/bin/sh
set -eu

if [ "$#" -ne 3 ]; then
  echo "Usage: $0 WINDOWS_GOSTSSL_BUILD MSYS2_APP_STAGE OUTPUT_DIRECTORY" >&2
  exit 2
fi
version=0.7.1
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
crypto=$(CDPATH= cd -- "$1" && pwd)
runtime=$(CDPATH= cd -- "$2" && pwd)
mkdir -p "$3"
out=$(CDPATH= cd -- "$3" && pwd)
stage=$(mktemp -d)
trap 'rm -rf -- "$stage"' EXIT

cp -R "$runtime/runtime" "$runtime/Licenses" "$stage/"
cp "$root"/licenses/*.txt "$root/LICENSE" "$root/NOTICE" "$stage/Licenses/"
sh "$root/packaging/stage-public-ca.sh" "$stage/public-ca"
python3 - "$root/assets" "$stage/cus-gost.ico" <<'PY'
from pathlib import Path
import struct
import sys
assets = Path(sys.argv[1])
images = [(size, (assets / f"cus-gost-{size}.png").read_bytes()) for size in (48, 256)]
offset = 6 + 16 * len(images)
with Path(sys.argv[2]).open("wb") as file:
    file.write(struct.pack("<HHH", 0, 1, len(images)))
    for size, data in images:
        file.write(struct.pack("<BBBBHHII", size % 256, size % 256, 0, 0, 1, 32, len(data), offset))
        offset += len(data)
    for _, data in images:
        file.write(data)
PY
cat > "$stage/application.rc" <<'RC'
1 ICON "cus-gost.ico"
RC
(
  cd "$stage"
  x86_64-w64-mingw32-windres -O coff application.rc application.syso
)
mkdir "$stage/source"
(cd "$root" && tar -cf - go.mod go.sum main.go main_windows.go tk26.go assets internal) |
  tar -xf - -C "$stage/source"
cp "$stage/application.syso" "$stage/source/cus_gost_windows_amd64.syso"
(
  cd "$stage/source"
  export GOOS=windows GOARCH=amd64 CC=x86_64-w64-mingw32-gcc
  export CGO_LDFLAGS="${CGO_LDFLAGS:-} -static-libgcc -lws2_32 -lcrypt32 -lbcrypt -ladvapi32"
  "$root/packaging/link-gostssl.sh" "$crypto" build -trimpath \
    -ldflags "-s -w -H windowsgui -X main.version=$version" -o "$stage/cus-gost.exe" .
)
# Retain a caller-requested staging copy for packaging diagnostics and smoke tests.
if [ -n "${CUS_GOST_WINDOWS_STAGE:-}" ]; then
  mkdir -p "$CUS_GOST_WINDOWS_STAGE"
  cp "$stage/cus-gost.exe" "$stage/cus-gost.ico" "$CUS_GOST_WINDOWS_STAGE/"
fi
makensis -V2 "-DPRODUCT_VERSION=$version" "-DAPP_STAGE=$stage" \
  "-DSETUP_FILE=$out/cus-gost-$version-windows-amd64-setup.exe" "$root/packaging/windows-installer.nsi"
