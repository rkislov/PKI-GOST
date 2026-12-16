#!/bin/sh
set -eu

if [ "$#" -ne 3 ]; then
  echo "Usage: $0 astra18|ubuntu|redos8|centos9 PATH_TO_AMD64_BINARY OUTPUT_DIRECTORY" >&2
  exit 2
fi
profile=$1
binary=$2
version=0.7.1
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
install -d "$3"
out=$(CDPATH= cd -- "$3" && pwd)
stage=$(mktemp -d)
trap 'rm -rf -- "$stage"' EXIT
pkg="$stage/payload"
install -d "$pkg/usr/share/doc/cus-gost/licenses" "$pkg/usr/bin" "$pkg/usr/share/applications"
install -m755 "$binary" "$pkg/usr/bin/cus-gost"
install -m644 "$root/packaging/cus-gost.desktop" "$pkg/usr/share/applications/cus-gost.desktop"
for size in 48 256; do
  icons="$pkg/usr/share/icons/hicolor/${size}x$size/apps"
  install -d "$icons"
  install -m644 "$root/assets/cus-gost-$size.png" "$icons/cus-gost.png"
done
cp "$root/LICENSE" "$pkg/usr/share/doc/cus-gost/copyright"
cp "$root/NOTICE" "$pkg/usr/share/doc/cus-gost/"
cp "$root"/licenses/*.txt "$pkg/usr/share/doc/cus-gost/licenses/"
sh "$root/packaging/stage-public-ca.sh" "$pkg/usr/share/cus-gost/public-ca"

case "$profile" in
  astra18|ubuntu)
    install -d "$pkg/DEBIAN"
    case "$profile" in
      astra18) gtk="libgtk-3-0 (>= 3.24)" ;;
      ubuntu) gtk="libgtk-3-0t64 (>= 3.24) | libgtk-3-0 (>= 3.24)" ;;
    esac
    cat > "$pkg/DEBIAN/control" <<CONTROL
Package: cus-gost
Version: $version-1~$profile
Section: admin
Priority: optional
Architecture: amd64
Maintainer: Roman Kislov <20784137+rkislov@users.noreply.github.com>
Depends: libc6 (>= 2.25), $gtk, librsvg2-common, adwaita-icon-theme, hicolor-icon-theme, fonts-dejavu-core
Homepage: https://github.com/rkislov/PKI-GOST
Description: CUS-GOST desktop certificate management
 Native graphical console for TLS and GOST certificates, certificate
 requests and certificate revocation lists.
CONTROL
    dpkg-deb -Zxz --root-owner-group --build "$pkg" "$out/cus-gost-$version-$profile-amd64.deb"
    ;;
  redos8|centos9)
    install -d "$stage/rpm/BUILD" "$stage/rpm/RPMS" "$stage/rpm/SOURCES"
    rpmbuild --target x86_64-linux -bb "$root/packaging/desktop-rpm-generic.spec" \
      --define "_topdir $stage/rpm" --define "_rpmdir $out" \
      --define '_prefix /usr' --define '_buildhost pki-gost.build' \
      --define '_rpmformat 4' --define '_binary_payload w6.xzdio' \
      --define "desktop_dist $profile" --define "desktop_payload $pkg"
    ;;
  *)
    echo "Unknown desktop target: $profile" >&2
    exit 2
    ;;
esac
