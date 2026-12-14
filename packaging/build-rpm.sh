#!/bin/sh
set -eu

version=0.5.0
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
arch=${1:-$(uname -m)}
out=${2:-"$root/dist"}
case "$arch" in
  x86_64) goarch=amd64 ;;
  aarch64 | arm64) arch=aarch64; goarch=arm64 ;;
  *) echo "Unsupported RPM architecture: $arch" >&2; exit 2 ;;
esac
mkdir -p "$out"
out=$(CDPATH= cd -- "$out" && pwd)
stage=$(mktemp -d)
trap 'chmod -R u+w -- "$stage" && rm -r -- "$stage"' EXIT
pkg="$stage/cus-gost-$version"
mkdir -p "$pkg" "$stage/rpm/SOURCES"
if [ -n "${EDI_CA_PREBUILT:-}" ]; then
  install -m755 "$EDI_CA_PREBUILT" "$pkg/cus-gost"
else
  gostssl_build=${EDI_CA_GOSTSSL_BUILD:-"$stage/gostssl"}
  mkdir -p "$gostssl_build"
  gostssl_build=$(CDPATH= cd -- "$gostssl_build" && pwd)
  "$root/packaging/build-gostssl.sh" "$gostssl_build"
  (cd "$root" && GOOS=linux GOARCH="$goarch" ./packaging/link-gostssl.sh "$gostssl_build" \
    build -trimpath -ldflags "-s -w -X main.version=$version" -o "$pkg/cus-gost" .)
fi
for file in "$root/packaging/cus-gost.desktop" "$root/licenses/"*.txt; do
  install -m644 "$file" "$pkg/"
done
install -m644 "$root/LICENSE" "$pkg/LICENSE.txt"
install -m644 "$root/NOTICE" "$pkg/NOTICE.txt"
install -m644 "$root/assets/cus-gost-48.png" "$pkg/"
install -m644 "$root/assets/cus-gost-256.png" "$pkg/"
sh "$root/packaging/stage-public-ca.sh" "$pkg/public-ca"
tar -C "$stage" -czf "$stage/rpm/SOURCES/cus-gost-$version.tar.gz" "cus-gost-$version"
rpmbuild -bb --target "$arch" --buildroot "$stage/buildroot" --define "_topdir $stage/rpm" \
  --define "_rpmdir $out" "$root/packaging/cus-gost.spec"
