#!/bin/sh
set -eu
version=0.7.2
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
arch=${1:-$(uname -m)}
out=${2:-"$root/dist"}
case "$arch" in
  x86_64) goarch=amd64 ;;
  arm64 | aarch64) arch=aarch64; goarch=arm64 ;;
  *) echo "Unsupported RPM architecture: $arch" >&2; exit 2 ;;
esac
mkdir -p "$out"
out=$(CDPATH= cd -- "$out" && pwd)
stage=$(mktemp -d)
trap 'rm -rf -- "$stage"' EXIT
pkg="$stage/cus-gost-headless-$version"
mkdir -p "$pkg" "$stage/rpm/SOURCES"
for component in server agent; do
  if [ -n "${CUS_GOST_HEADLESS_PREBUILT:-}" ]; then
    install -m755 "$CUS_GOST_HEADLESS_PREBUILT/cus-gost-$component" "$pkg/cus-gost-$component"
  else
    (cd "$root" && CGO_ENABLED=0 GOOS=linux GOARCH="$goarch" go build -trimpath \
      -ldflags '-s -w' -o "$pkg/cus-gost-$component" "./cmd/cus-gost-$component")
  fi
done
install -m644 "$root"/packaging/headless/*.service "$root"/packaging/headless/*.timer \
  "$root"/packaging/headless/*.sysusers "$root"/packaging/headless/*.json \
  "$root"/packaging/headless/*.example.conf "$root"/packaging/headless/*.example.cfg \
  "$root/docs/directory.md" "$root/docs/domain-logon.md" "$root/licenses/ldap-dependencies.txt" "$root/docs/deployment.md" "$root/docs/operator.md" "$root/docs/linux-agent.md" \
  "$root/docs/protocols.md" "$root/docs/acme-client.md" "$root/licenses/go-jose.txt" "$root/licenses/go-crypto.txt" \
  "$root/LICENSE" "$root/NOTICE" "$root/licenses/go-gostcrypto.txt" "$root/licenses/go-runtime.txt" "$pkg/"
sh "$root/packaging/stage-public-ca.sh" "$pkg/public-ca"
tar -C "$stage" -czf "$stage/rpm/SOURCES/cus-gost-headless-$version.tar.gz" "cus-gost-headless-$version"
rpmbuild -bb --target "$arch" --buildroot "$stage/buildroot" --define "_topdir $stage/rpm" \
  --define "_rpmdir $out" "$root/packaging/headless/cus-gost-headless.spec"
