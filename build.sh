#!/bin/sh
set -eu
cd "$(dirname "$0")"
target=${1:-linux}
case "$target" in
  linux)
    test "$(uname -m)" = x86_64 || exit 2
    package=linux-amd64 ;;
  openwrt)
    : "${OPENWRT_CC:?SDK C compiler}"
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
if [ "$target" = linux ]; then
  # Verify the installed binary, not the build tree (which may have an RPATH).
  dynamic=$(readelf -d "$stage/wushang-agent")
  if echo "$dynamic" | grep -Eq 'NEEDED.*lib(protobuf|tomlplusplus|websockets)'; then
    echo 'Unexpected runtime dependency in portable Linux package' >&2
    exit 1
  fi
  env -u LD_LIBRARY_PATH "$stage/wushang-agent" sample
  for dep in libprotobuf-dev libwebsockets-dev libtomlplusplus-dev; do
    file="${DEB_DOC_ROOT:-/usr/share/doc}/$dep/copyright"
    if [ -f "$file" ]; then cp "$file" "$stage/NOTICE-$dep"; fi
  done
fi
(cd "$stage" && sha256sum ./* > SHA256SUMS)
tar -czf "dist/wushang-agent-$package.tar.gz" -C "$stage" .
