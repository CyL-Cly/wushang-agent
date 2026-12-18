#!/usr/bin/env bash
# 输出当前检出版本的发布版本号（来自 CMakeLists.txt 的 project(... VERSION ...)）。
#
# 若能确定当前检出点带有 tag（tag_push 触发），则要求该 tag 正好是 v<工程版本>，
# 否则直接失败，避免把产物挂到错误的 tag 上；无法确定 tag（api_trigger 手动重跑
# 在普通分支上）时只输出工程版本号。
set -eu

repo="$(cd "$(dirname "$0")/.." && pwd)"
version="$(sed -n 's/^project(wushang_agent VERSION \([0-9][0-9.]*\) LANGUAGES.*/\1/p' "$repo/CMakeLists.txt")"
[ -n "$version" ] || { echo "cannot read project version from CMakeLists.txt" >&2; exit 1; }

ref="${CNB_BRANCH:-}"
case "$ref" in
  v[0-9]*.[0-9]*.[0-9]*) ;;
  *) ref="$(git -C "$repo" describe --tags --exact-match 2>/dev/null || true)" ;;
esac

if [ -n "$ref" ]; then
  [ "$ref" = "v$version" ] || {
    echo "tag $ref does not match project version $version" >&2
    exit 1
  }
fi

printf '%s\n' "$version"
