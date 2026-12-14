#!/bin/sh
set -eu

openssl_version=3.5.10
openssl_sha256=809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03
gost_commit=09fdd535fae018815651f34af6462fc280c3002e
jobs=${EDI_CA_BUILD_JOBS:-4}
packaging=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)

if [ "$#" -ne 1 ]; then
  echo "Usage: $0 BUILD_DIRECTORY" >&2
  exit 2
fi
mkdir -p "$1"
build=$(CDPATH= cd -- "$1" && pwd)
prefix="$build/openssl/install"
archive="$build/openssl-$openssl_version.tar.gz"
source="$build/openssl-$openssl_version"
gost="$build/gost-engine"
mkdir -p "$build/openssl"
if [ ! -f "$archive" ]; then
  curl -fsSL --retry 2 -o "$archive.tmp" \
    "https://github.com/openssl/openssl/releases/download/openssl-$openssl_version/openssl-$openssl_version.tar.gz"
  mv "$archive.tmp" "$archive"
fi
if command -v sha256sum >/dev/null 2>&1; then
  actual=$(sha256sum < "$archive")
else
  actual=$(shasum -a 256 < "$archive")
fi
if [ "${actual%% *}" != "$openssl_sha256" ]; then
  echo "OpenSSL source archive checksum mismatch" >&2
  exit 1
fi

patch_file="$packaging/openssl-gost-pbe.patch"
applied="$build/openssl-gost-pbe.applied"
if [ ! -f "$prefix/lib/libcrypto.a" ] || ! cmp -s "$patch_file" "$applied"; then
  if [ ! -d "$source" ]; then
    tar -xzf "$archive" -C "$build"
  fi
  if ! git -C "$source" apply --reverse --check "$patch_file" 2>/dev/null; then
    if [ -f "$applied" ] && git -C "$source" apply --reverse --check "$applied" 2>/dev/null; then
      git -C "$source" apply --reverse "$applied"
    fi
    git -C "$source" apply "$patch_file"
  fi
  (
    cd "$build/openssl"
    if [ ! -f Makefile ]; then
      "$source/Configure" ${EDI_CA_OPENSSL_TARGET:+"$EDI_CA_OPENSSL_TARGET"} \
        no-shared no-module no-dso no-tests no-apps --prefix="$prefix" --libdir=lib
    fi
    make -j "$jobs" build_libs
    make install_dev
  )
  cp "$patch_file" "$applied"
fi

if [ ! -d "$gost/.git" ]; then
  git clone --branch v3.0.5 --depth 1 https://github.com/gost-engine/engine.git "$gost"
fi
if [ "$(git -C "$gost" rev-parse HEAD)" != "$gost_commit" ]; then
  echo "Unexpected gost-engine revision" >&2
  exit 1
fi
if [ ! -f "$gost/libprov/CMakeLists.txt" ]; then
  git -C "$gost" submodule update --init --recursive
fi
# Build the upstream library entry point (GOST_provider_init) as an archive.
awk '
  /install\(TARGETS lib_gost_prov EXPORT/ { skip = 1 }
  skip { if (/DESTINATION/) skip = 0; next }
  { sub(/add_library\(lib_gost_prov SHARED/, "add_library(lib_gost_prov STATIC"); print }
' "$gost/cmake/provider.cmake" > "$gost/cmake/provider.cmake.static"
mv "$gost/cmake/provider.cmake.static" "$gost/cmake/provider.cmake"
set --
if [ -n "${EDI_CA_CMAKE_SYSTEM_PROCESSOR:-}" ]; then
  set -- -DCMAKE_SYSTEM_NAME="${EDI_CA_CMAKE_SYSTEM_NAME:-Linux}" -DCMAKE_SYSTEM_PROCESSOR="$EDI_CA_CMAKE_SYSTEM_PROCESSOR" \
    -DADDCARRY_U64=0 -DRELAXED_ALIGNMENT=0
fi
PKG_CONFIG_LIBDIR="$prefix/lib/pkgconfig" PKG_CONFIG_PATH= \
cmake -S "$gost" -B "$build/provider" -DCMAKE_BUILD_TYPE=Release \
  -DOPENSSL_ROOT_DIR="$prefix" -DOPENSSL_USE_STATIC_LIBS=TRUE \
  -DOPENSSL_INCLUDE_DIR="$prefix/include" -DOPENSSL_CRYPTO_LIBRARY="$prefix/lib/libcrypto.a" \
  -DOPENSSL_SSL_LIBRARY="$prefix/lib/libssl.a" -DOPENSSL_ENGINES_DIR="$prefix/lib/engines-3" \
  -DGOST_BUILD_ENGINE=OFF -DGOST_BUILD_STATIC_ENGINE=OFF -DGOST_BUILD_PROVIDER=ON "$@"
cmake --build "$build/provider" --target lib_gost_prov --parallel "$jobs"
