#!/usr/bin/env bash
# 输出当前检出版本的发布版本号（来自 CMakeLists.txt 的 project(... VERSION ...)）。
#
# 若环境变量 CNB_BRANCH 形如 v<major>.<minor>.<patch>（tag_push 触发），
# 则要求它与工程版本一致，否则直接失败，避免把产物挂到错误的 tag 上。
set -eu

repo="$(cd "$(dirname "$0")/.." && pwd)"
version="$(sed -n 's/^project(wushang_agent VERSION \([0-9][0-9.]*\) LANGUAGES.*/\1/p' "$repo/CMakeLists.txt")"
[ -n "$version" ] || { echo "cannot read project version from CMakeLists.txt" >&2; exit 1; }

ref="${CNB_BRANCH:-}"
if printf '%s' "$ref" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+$'; then
  [ "$ref" = "v$version" ] || {
    echo "tag $ref does not match project version $version" >&2
    exit 1
  }
fi

printf '%s\n' "$version"
