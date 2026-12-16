#!/bin/sh
# Usage: build-acme.sh linux|windows|macos amd64|arm64 OUTPUT [portable|deb|alt|rpm]
set -eu
version=0.7.2-dev
target=$1
cpu=$2
case "$cpu" in
  amd64) arch=x86_64 ;;
  arm64) arch=aarch64 ;;
  *) exit 2 ;;
esac
mkdir -p "$3"
out=$(cd "$3" && pwd)
root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"
stage=$(mktemp -d)
trap 'rm -rf -- "$stage"' EXIT
export COPYFILE_DISABLE=1
base=cus-gost-acme-$version
docs() {
 mkdir -p "$1"
 cp LICENSE NOTICE licenses/go-runtime.txt licenses/go-crypto.txt licenses/golang-x-sys.txt licenses/go-gostcrypto.txt \
  docs/acme-client.md cmd/cus-gost-acme/client.example.json cmd/cus-gost-acme/client.gost.example.json cmd/cus-gost-acme/client.gost512.example.json "$1/"
}
build() {
 if [ -n "${ACME_PREBUILT:-}" ]; then
  install -m755 "$ACME_PREBUILT" "$1"
 else
  CGO_ENABLED=0 GOOS=$os GOARCH=$cpu go build -buildvcs=false -trimpath -ldflags '-s -w' -o "$1" ./cmd/cus-gost-acme
 fi
}
pkg="$stage/pkg"
case "$target" in
 windows)
  os=windows
  docs "$pkg"
  build "$pkg/cus-gost-acme.exe"
  cp packaging/acme/renew-task.ps1 "$pkg/"
  makensis -V2 "-DOUTPUT=$out/$base-windows-$cpu-setup.exe" "-DSTAGE=$pkg" "-DVERSION=$version" packaging/acme/windows.nsi
  ;;
 macos)
  os=darwin
  doc="$pkg/usr/local/share/doc/cus-gost-acme"
  mkdir -p "$pkg/usr/local/bin"
  docs "$doc"
  build "$pkg/usr/local/bin/cus-gost-acme"
  cp packaging/acme/ru.pki-gost.acme.plist "$doc/"
  pkgbuild --root "$pkg" --ownership recommended --identifier ru.pki-gost.acme --version "$version" --install-location / "$out/$base-macos-$cpu.pkg"
  ;;
 linux)
  os=linux
  case "${4:-portable}" in
   portable)
    docs "$pkg"
    build "$pkg/cus-gost-acme"
    tar -C "$pkg" -czf "$out/$base-linux-$arch.tar.gz" .
    ;;
   deb|alt|rpm)
    docs "$pkg/usr/share/doc/cus-gost-acme"
    mkdir -p "$pkg/usr/bin" "$pkg/units"
    build "$pkg/usr/bin/cus-gost-acme"
    cp packaging/acme/*.service packaging/acme/*.timer "$pkg/units/"
    case "$4" in
     deb)
      mkdir -p "$pkg/DEBIAN" "$pkg/lib/systemd"
      mv "$pkg/units" "$pkg/lib/systemd/system"
      cat > "$pkg/DEBIAN/control" <<CONTROL
Package: cus-gost-acme
Version: $version-1
Section: admin
Priority: optional
Architecture: $cpu
Maintainer: Roman Kislov <20784137+rkislov@users.noreply.github.com>
Description: Standalone ACME v2 client for PKI-GOST
CONTROL
      dpkg-deb -Zxz --root-owner-group --build "$pkg" "$out/$base-astra-ubuntu-$cpu.deb"
      ;;
     alt|rpm)
      mkdir -p "$stage/rpm/BUILD" "$stage/rpm/SOURCES" "$stage/rpm/RPMS"
      if [ "$4" = alt ]; then
       release=alt1
       set -- --target "$arch" --buildroot "$stage/buildroot" --define '_unitdir /lib/systemd/system'
      else
       release=1.el
       set -- --target "$arch-linux" --define '_unitdir /usr/lib/systemd/system' \
        --define '_prefix /usr' --define '_rpmformat 4' --define '_binary_payload w6.xzdio' \
        --define '__os_install_post %{nil}' --define 'debug_package %{nil}' --define '_buildhost pki-gost.build'
      fi
      rpmbuild -bb "$@" --define "acme_release $release" --define "acme_payload $pkg" \
       --define "_topdir $stage/rpm" --define "_rpmdir $out" "$root/packaging/acme/client.spec"
      ;;
    esac
    ;;
   *) exit 2 ;;
  esac
  ;;
 *) exit 2 ;;
esac
