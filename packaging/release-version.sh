#!/bin/sh
# Validate the selected platform at the tag before building or signing.
set -eu
repo="$(cd "$(dirname "$0")/.." && pwd)"
platform="${1:?expected platform}"
version="$(python3 "$repo/packaging/platform_versions.py" "$platform")"
tag="${platform%%-*}-v$version"
case "${CNB_BRANCH:-}" in
  "$tag"|"refs/tags/$tag") ;;
  "") git -C "$repo" tag --points-at HEAD | grep -Fxq "$tag" || { echo "expected tag $tag" >&2; exit 1; } ;;
  *) echo "expected tag $tag, got $CNB_BRANCH" >&2; exit 1 ;;
esac
printf '%s\n' "$version"
