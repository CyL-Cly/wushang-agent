#!/usr/bin/env python3
"""把 dist/v<版本>/ 下的产物发布到 cnb.cool 的 Release。

设计目标是允许多条流水线（CNB 构建 Linux/OpenWrt、GitHub Actions 构建 Windows）
各自上传自己那一端的产物，最后一条完成的流水线负责把 Release 发布为正式版：

  * 按 tag 查找 Release，不存在则以草稿（draft）创建；
  * 上传目录内所有文件，同名资产覆盖；
  * SHA256SUMS 与远端已有内容合并（按文件名去重，本地条目优先）；
  * 只有当 --expect 列出的平台都具备 归档 + .bin + .manifest 时，才把草稿发布为
    正式版并标记为 latest；否则保持草稿并打印缺失项，退出码仍为 0。

鉴权：环境变量 CNB_TOKEN（CNB 流水线内置）或 CNB_API_TOKEN，或 --token。
仓库：--repo，默认取环境变量 CNB_REPO_SLUG，回退 runner_action/wushang-agent。
"""
import argparse
import json
import os
import random
import sys
import tempfile
import time
import urllib.error
import urllib.request

API = os.environ.get("CNB_API", "https://api.cnb.cool")
WEB = os.environ.get("CNB_WEB", "https://cnb.cool")
ARCHIVE_EXT = {"windows-amd64": "zip"}
TRANSIENT_HTTP_CODES = {429, 500, 502, 503, 504}


class ApiError(SystemExit):
    """HTTP API 调用失败，保留状态码供并发竞态等场景判断。"""

    def __init__(self, status_code, method, url, detail):
        self.status_code = status_code
        self.method = method
        self.url = url
        self.detail = detail
        super().__init__(f"HTTP {status_code} for {method} {url}: {detail}")


def call(method, url, token, data=None, raw=None, content_type=None, timeout=600, retries=3):
    headers = {"Accept": "application/vnd.cnb.api+json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    body = None
    if data is not None:
        body = json.dumps(data).encode()
        headers["Content-Type"] = "application/json"
    elif raw is not None:
        body = raw
        if content_type:
            headers["Content-Type"] = content_type

    payload = b""
    for attempt in range(retries + 1):
        request = urllib.request.Request(url, data=body, headers=headers, method=method)
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                payload = response.read()
            break
        except urllib.error.HTTPError as error:
            detail = error.read().decode("utf-8", "replace")[:500]
            if error.code in TRANSIENT_HTTP_CODES and attempt < retries:
                delay = 2 ** attempt
                print(f"transient HTTP {error.code} for {method} {url}, retry in {delay}s ({attempt + 1}/{retries})",
                      flush=True)
                time.sleep(delay)
                continue
            raise ApiError(error.code, method, url, detail) from error
        except urllib.error.URLError as error:
            if attempt < retries:
                delay = 2 ** attempt
                print(f"transient network error for {method} {url}: {error.reason}, retry in {delay}s ({attempt + 1}/{retries})",
                      flush=True)
                time.sleep(delay)
                continue
            raise SystemExit(f"network error for {method} {url}: {error.reason}") from error
    if not payload:
        return {}
    try:
        return json.loads(payload)
    except ValueError:
        return {}


def find_release(repo, tag, token):
    try:
        return call("GET", f"{API}/{repo}/-/releases/tags/{tag}", token)
    except ApiError as error:
        if error.status_code == 404:
            return None
        raise


def ensure_release(repo, tag, name, body, target, token, retries=3, prerelease=False):
    """查找或创建草稿 Release；多条流水线并发创建冲突时自动回查复用。"""
    release = find_release(repo, tag, token)
    if release is not None:
        print(f"reusing release {tag} (id {release.get('id')}, draft={release.get('draft')})", flush=True)
        return release

    try:
        release = call("POST", f"{API}/{repo}/-/releases", token,
                       data={"tag_name": tag, "name": name, "body": body,
                             "target_commitish": target or f"refs/tags/{tag}",
                             "draft": True, "prerelease": bool(prerelease), "make_latest": "false"})
        print(f"created draft release {tag} (id {release.get('id')})", flush=True)
        return release
    except ApiError as error:
        if error.status_code not in {400, 409, 422}:
            raise
        print(f"create release race (HTTP {error.status_code}) for {tag}, checking existing release...", flush=True)
        for attempt in range(retries):
            time.sleep(1.5)
            existing = find_release(repo, tag, token)
            if existing is not None:
                print(f"adopted release {tag} (id {existing.get('id')}, draft={existing.get('draft')})", flush=True)
                return existing
            if attempt + 1 == retries:
                raise


def asset_names(release):
    return {asset.get("name") for asset in release.get("assets") or []}


def upload(repo, release_id, tag, path, name, token):
    size = os.path.getsize(path)
    ticket = call("POST", f"{API}/{repo}/-/releases/{release_id}/asset-upload-url", token,
                  data={"asset_name": name, "size": size, "overwrite": True, "ttl": 0})
    upload_url, verify_url = ticket.get("upload_url"), ticket.get("verify_url")
    if not upload_url or not verify_url:
        raise SystemExit(f"no upload ticket for {name}: {ticket}")
    with open(path, "rb") as handle:
        call("PUT", upload_url, token, raw=handle.read(),
             content_type="application/octet-stream")
    call("POST", verify_url, token, data={})
    print(f"uploaded {name} ({size} bytes)", flush=True)


def remote_checksums(repo, tag):
    """读取远端 Release 里已有的 SHA256SUMS，返回 {文件名: sha256}。"""
    entries = {}
    remote_url = f"{WEB}/{repo}/-/releases/download/{tag}/SHA256SUMS"
    try:
        request = urllib.request.Request(remote_url, headers={"Accept": "*/*"})
        with urllib.request.urlopen(request, timeout=120) as response:
            for line in response.read().decode("utf-8", "replace").splitlines():
                parts = line.split()
                if len(parts) == 2:
                    entries[parts[1]] = parts[0]
    except (urllib.error.HTTPError, urllib.error.URLError):
        pass
    return entries


def local_checksums(path):
    entries = {}
    with open(path, encoding="utf-8") as handle:
        for line in handle:
            parts = line.split()
            if len(parts) == 2:
                entries[parts[1]] = parts[0]
    return entries


def write_checksums(entries):
    handle = tempfile.NamedTemporaryFile("w", encoding="ascii", newline="\n",
                                         suffix=".sha256sums", delete=False)
    with handle:
        handle.write("".join(f"{entries[name]}  {name}\n" for name in sorted(entries)))
    return handle.name


def sync_checksums(repo, release_id, tag, path, token, attempts=5):
    """把本地 SHA256SUMS 与远端合并后上传。

    多条流水线（CNB 的 Linux / OpenWrt、GitHub Actions 的 Windows）会并行往同一个
    Release 上传，如果双方都先读到旧的远端内容再覆盖，就会丢掉对方的条目。这里在
    上传后重新读取远端内容，一旦发现上传前存在的条目消失就重新合并再上传。
    """
    local = local_checksums(path)
    last_missing = {}
    last_lost = []
    for attempt in range(attempts):
        before = remote_checksums(repo, tag)
        merged = dict(before)
        merged.update(local)
        temporary = write_checksums(merged)
        try:
            upload(repo, release_id, tag, temporary, "SHA256SUMS", token)
        finally:
            os.unlink(temporary)
        after = remote_checksums(repo, tag)
        lost = [name for name in before if name not in after]
        missing = {name: value for name, value in local.items() if after.get(name) != value}
        if not lost and not missing:
            return
        last_lost = lost
        last_missing = missing
        if attempt + 1 < attempts:
            delay = 2.0 + random.uniform(0.5, 2.5)
            print("checksums raced (lost: %s; missing: %s), retry %d in %.1fs"
                  % (", ".join(lost) or "-", ", ".join(missing) or "-", attempt + 1, delay), flush=True)
            time.sleep(delay)
    if last_missing:
        raise SystemExit(
            "failed to sync SHA256SUMS after %d attempts (lost: %s; missing: %s)"
            % (attempts, ", ".join(last_lost) or "-", ", ".join(last_missing) or "-")
        )


def missing_platforms(expected, names):
    missing = []
    for platform in expected:
        stem = f"wushang-agent-{platform}"
        archive = f"{stem}.{ARCHIVE_EXT.get(platform, 'tar.gz')}"
        for required in (archive, f"{stem}.bin", f"{stem}.manifest"):
            if required not in names:
                missing.append(required)
    return missing


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tag", required=True, help="例如 v2.1.6")
    parser.add_argument("--dir", required=True, help="产物目录，例如 dist/v2.1.6")
    parser.add_argument("--repo", default=os.environ.get("CNB_REPO_SLUG", "runner_action/wushang-agent"))
    parser.add_argument("--token", default=os.environ.get("CNB_API_TOKEN") or os.environ.get("CNB_TOKEN", ""))
    parser.add_argument("--name", help="Release 标题，默认 Wushang Agent <tag>")
    parser.add_argument("--body", help="Release 说明")
    parser.add_argument("--body-file", help="从文件读取 Release 说明")
    parser.add_argument("--target", help="创建 Release 时指向的 ref，默认 refs/tags/<tag>")
    parser.add_argument("--expect", default="", help="逗号分隔的平台列表；全部齐全才发布为正式版")
    parser.add_argument("--draft", action="store_true",
                        help="始终保持草稿（上传 CI 日志等非发布内容时使用，避免抢占 latest）")
    parser.add_argument("--prerelease", action="store_true",
                        help="发布为预发布版（prerelease=true, make_latest=false，不抢占 latest）")
    parser.add_argument("--dry-run", action="store_true", help="只打印将要上传的文件，不调用写接口")
    args = parser.parse_args()

    if not os.path.isdir(args.dir):
        raise SystemExit(f"missing directory: {args.dir}")
    files = sorted(name for name in os.listdir(args.dir)
                   if os.path.isfile(os.path.join(args.dir, name))
                   and not name.startswith(".") and not name.endswith(".merged"))
    if not files:
        raise SystemExit(f"no files under {args.dir}")

    if args.dry_run:
        print(f"[dry-run] repo={args.repo} tag={args.tag}")
        for name in files:
            print(f"[dry-run] would upload {name} ({os.path.getsize(os.path.join(args.dir, name))} bytes)")
        return 0

    if not args.token:
        raise SystemExit("no token: set CNB_TOKEN / CNB_API_TOKEN or pass --token")

    default_body = f"Wushang Agent {args.tag}"
    name = args.name or default_body
    raw_body = args.body
    if args.body_file:
        with open(args.body_file, encoding="utf-8") as handle:
            raw_body = handle.read()
    trimmed_body = (raw_body or "").strip()
    custom_body = trimmed_body if trimmed_body and trimmed_body != default_body else None
    create_body = custom_body or default_body

    release = ensure_release(args.repo, args.tag, name, create_body, args.target, args.token,
                             prerelease=args.prerelease)
    release_id = release.get("id")
    if not release_id:
        raise SystemExit(f"cannot resolve release id: {release}")

    for filename in files:
        path = os.path.join(args.dir, filename)
        if filename == "SHA256SUMS":
            sync_checksums(args.repo, release_id, args.tag, path, args.token)
            continue
        upload(args.repo, release_id, args.tag, path, filename, args.token)

    if args.draft:
        print(f"release {args.tag} kept as draft (--draft)", flush=True)
        return 0

    release = find_release(args.repo, args.tag, args.token) or {}
    names = asset_names(release)
    if args.prerelease:
        patch_data = {"name": name, "draft": False, "prerelease": True, "make_latest": "false"}
        existing_body = (release.get("body") or "").strip()
        if custom_body:
            patch_data["body"] = custom_body
        elif not existing_body:
            patch_data["body"] = default_body
        call("PATCH", f"{API}/{args.repo}/-/releases/{release_id}", args.token, data=patch_data)
        print(f"published {args.tag} as prerelease with {len(names)} assets", flush=True)
        print(f"download base: {WEB}/{args.repo}/-/releases/download/{args.tag}/", flush=True)
        return 0

    expected = [item.strip() for item in args.expect.split(",") if item.strip()]
    missing = missing_platforms(expected, names)
    if missing:
        print("release kept as draft; missing assets: " + ", ".join(missing), flush=True)
        return 0

    patch_data = {"name": name, "draft": False, "prerelease": False, "make_latest": "true"}
    existing_body = (release.get("body") or "").strip()
    if custom_body:
        patch_data["body"] = custom_body
    elif not existing_body:
        patch_data["body"] = default_body

    call("PATCH", f"{API}/{args.repo}/-/releases/{release_id}", args.token, data=patch_data)
    print(f"published {args.tag} as latest with {len(names)} assets", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
