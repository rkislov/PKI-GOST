#!/bin/sh
set -eu

version=0.7.4
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
if [ "$(uname -s)" != Darwin ] || [ "$(uname -m)" != arm64 ]; then
  echo "This macOS package is built on Apple Silicon." >&2
  exit 1
fi

brew_prefix=$(brew --prefix)
mkdir -p "${1:-$root/dist}"
out=$(CDPATH= cd -- "${1:-$root/dist}" && pwd)
stage=$(mktemp -d)
trap 'rm -rf -- "$stage"' EXIT
contents="$stage/ЦУС-ГОСТ.app/Contents"
mkdir -p "$contents/MacOS" "$contents/Resources/Licenses"
gostssl_build=${CUS_GOST_GOSTSSL_BUILD:-"$stage/gostssl"}
mkdir -p "$gostssl_build"
gostssl_build=$(CDPATH= cd -- "$gostssl_build" && pwd)
if [ "${CUS_GOST_USE_EXISTING_GOSTSSL:-0}" != 1 ]; then
  "$root/packaging/build-gostssl.sh" "$gostssl_build"
fi
(
  cd "$root"
  GOOS=darwin GOARCH=arm64 ./packaging/link-gostssl.sh "$gostssl_build" build -trimpath \
    -ldflags "-s -w -X main.version=$version" -o "$contents/MacOS/cus-gost" .
)
cp "$root/licenses/"*.txt "$contents/Resources/Licenses/"
cp "$root/LICENSE" "$contents/Resources/Licenses/LICENSE.txt"
cp "$root/NOTICE" "$contents/Resources/Licenses/NOTICE.txt"
sh "$root/packaging/stage-public-ca.sh" "$contents/Resources/public-ca"
python3 "$root/packaging/bundle-macos.py" "$brew_prefix" "$contents" "$contents/MacOS/cus-gost" "$version" \
  "$root/assets/cus-gost.png"

sign() {
  if [ -n "${CUS_GOST_APP_SIGN_IDENTITY:-}" ]; then
    codesign --force --options runtime --timestamp --sign "$CUS_GOST_APP_SIGN_IDENTITY" "$1"
  else
    codesign --force --timestamp=none --sign - "$1"
  fi
}
for library in "$contents/Frameworks/"*.dylib; do
  sign "$library"
done
app="$stage/ЦУС-ГОСТ.app"
sign "$app"
codesign --verify --deep --strict "$app"
package="$out/cus-gost-$version-macos-arm64.pkg"
set --
if [ -n "${CUS_GOST_INSTALLER_SIGN_IDENTITY:-}" ]; then
  set -- --sign "$CUS_GOST_INSTALLER_SIGN_IDENTITY"
fi
productbuild "$@" --component "$app" /Applications "$package"
