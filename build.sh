#!/bin/sh
set -eu
cd "$(dirname "$0")"
target=${1:-linux}
case "$target" in
  linux)
    test "$(uname -m)" = x86_64 || exit 2
    package=linux-amd64 ;;
  openwrt)
    : "${OPENWRT_CXX:?SDK C++ compiler}" "${TARGET_STAGING:?target staging dir}" "${HOST_PROTOC:?matching host protoc}" "${STAGING_DIR:?SDK staging_dir}"
    export PKG_CONFIG_SYSROOT_DIR="$TARGET_STAGING" PKG_CONFIG_LIBDIR="$TARGET_STAGING/usr/lib/pkgconfig" PKG_CONFIG_PATH=
    package=openwrt-25.12-arm64 ;;
  *) exit 2 ;;
esac
sha256sum -c protocol/SHA256SUMS
cmake --preset "$target"
cmake --build "build/$target" --parallel "${JOBS:-2}"
if [ "$target" = linux ]; then ctest --test-dir build/linux --output-on-failure; fi
mkdir -p dist
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
cmake --install "build/$target" --prefix "$stage"
(cd "$stage" && sha256sum ./* > SHA256SUMS)
tar -czf "dist/wushang-agent-$package.tar.gz" -C "$stage" .
