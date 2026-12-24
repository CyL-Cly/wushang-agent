#!/usr/bin/env python3
"""Publish one platform and update only its slot in the shared CNB feed."""
import argparse
import hashlib
import json
import os
import re
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

from platform_versions import LAST_SHARED, PLATFORMS, parse_tag, version_key, versions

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


def upload(repo, release_id, tag, path, name, token, overwrite=True):
    size = os.path.getsize(path)
    ticket = call("POST", f"{API}/{repo}/-/releases/{release_id}/asset-upload-url", token,
                  data={"asset_name": name, "size": size, "overwrite": overwrite, "ttl": 0})
    upload_url, verify_url = ticket.get("upload_url"), ticket.get("verify_url")
    if not upload_url or not verify_url:
        raise SystemExit(f"no upload ticket for {name}: {ticket}")
    with open(path, "rb") as handle:
        call("PUT", upload_url, token, raw=handle.read(),
             content_type="application/octet-stream")
    call("POST", verify_url, token, data={})
    print(f"uploaded {name} ({size} bytes)", flush=True)


FEED = "stable"


def download(repo, tag, name):
    url = f"{WEB}/{repo}/-/releases/download/{tag}/{name}"
    for attempt in range(4):
        try:
            with urllib.request.urlopen(url, timeout=120) as response:
                return response.read()
        except (urllib.error.URLError, TimeoutError):
            if attempt == 3:
                raise
            time.sleep(2 ** attempt)


def files_for(platform):
    stem = "wushang-agent-" + platform
    return (stem + "." + ARCHIVE_EXT.get(platform, "tar.gz"), stem + ".bin", stem + ".manifest")


def archive_manifest_for(platform):
    """Signed manifest covering the install archive (verified by first-install bootstraps)."""
    return "wushang-agent-" + platform + ".archive.manifest"


def attestation_for(platform):
    """SBOM and provenance generated by packaging/sbom.py."""
    stem = "wushang-agent-" + platform
    return (stem + ".sbom.json", stem + ".provenance.json")


def pinned_public_key():
    """The Ed25519 public key the agent binary trusts (src/app/update.cpp)."""
    path = Path(__file__).resolve().parent.parent / "src" / "app" / "update.cpp"
    text = path.read_text(encoding="utf-8")
    match = re.search(r'"(-----BEGIN PUBLIC KEY-----.*?-----END PUBLIC KEY-----(?:\\n|\n)?)"', text, re.DOTALL)
    if not match:
        raise SystemExit("cannot find the Ed25519 public key in src/app/update.cpp")
    pem = "".join(re.findall(r'"([^"]*)"', match.group(0))).replace("\\n", "\n")
    return pem if pem.endswith("\n") else pem + "\n"


def verify_manifest_signature(path, openssl=None):
    """A manifest is 64 raw signature bytes followed by the signed metadata."""
    blob = path.read_bytes()
    if len(blob) <= 64:
        raise SystemExit(f"{path.name} is too short to contain a signature")
    openssl = openssl or os.environ.get("OPENSSL") or "openssl"
    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        (directory / "sig").write_bytes(blob[:64])
        (directory / "meta").write_bytes(blob[64:])
        (directory / "pub.pem").write_text(pinned_public_key(), encoding="ascii")
        try:
            result = subprocess.run(
                [openssl, "pkeyutl", "-verify", "-rawin", "-pubin",
                 "-inkey", str(directory / "pub.pem"),
                 "-in", str(directory / "meta"),
                 "-sigfile", str(directory / "sig")],
                capture_output=True)
        except OSError as error:
            raise SystemExit(f"cannot run {openssl} to verify {path.name}: {error}")
        if result.returncode != 0:
            raise SystemExit(f"signature verification failed for {path.name}")


def check_package(directory, platform, version, require_archive_manifest=True, require_attestation=False,
                  verify_signatures=False):
    archive, binary, manifest = files_for(platform)
    archive_manifest = archive_manifest_for(platform)
    hashes = {}
    for line in (directory / "SHA256SUMS").read_text(encoding="ascii").splitlines():
        if line.strip():
            digest, filename = line.split()
            hashes[filename] = digest
    for name in (archive, binary, manifest):
        if hashes.get(name) != hashlib.sha256((directory / name).read_bytes()).hexdigest():
            raise SystemExit(f"Invalid SHA256SUMS entry for {name}")
    size = (directory / binary).stat().st_size
    expected = f"wushang-v1 {platform} {version} {size} {hashes[binary]}\n"
    if (directory / manifest).read_bytes()[64:] != expected.encode("ascii"):
        raise SystemExit(f"Wrong platform, version or binary in {manifest}")
    if verify_signatures:
        verify_manifest_signature(directory / manifest)
    if not require_archive_manifest:
        return
    # The archive manifest is what an installer checks before unpacking, so a
    # release that cannot prove its archive must never be published.
    if not (directory / archive_manifest).is_file():
        raise SystemExit(f"Missing {archive_manifest}")
    if hashes.get(archive_manifest) != hashlib.sha256((directory / archive_manifest).read_bytes()).hexdigest():
        raise SystemExit(f"Invalid SHA256SUMS entry for {archive_manifest}")
    archive_size = (directory / archive).stat().st_size
    expected = f"wushang-archive-v1 {platform} {version} {archive_size} {hashes[archive]}\n"
    if (directory / archive_manifest).read_bytes()[64:] != expected.encode("ascii"):
        raise SystemExit(f"Wrong platform, version or archive in {archive_manifest}")
    if verify_signatures:
        verify_manifest_signature(directory / archive_manifest)
    if not require_attestation:
        return
    # A formal release must ship an SBOM and a provenance record, both listed
    # in SHA256SUMS so the published copies can be verified after download.
    for name in attestation_for(platform):
        if not (directory / name).is_file():
            raise SystemExit(f"Missing {name} (run packaging/sbom.py before publishing)")
        if hashes.get(name) != hashlib.sha256((directory / name).read_bytes()).hexdigest():
            raise SystemExit(f"Invalid SHA256SUMS entry for {name}")


def publish(repo, release, token, *, latest=False, prerelease=False, body=None):
    data = {"draft": False, "prerelease": prerelease, "make_latest": "true" if latest else "false"}
    if body:
        data["body"] = body
    call("PATCH", f"{API}/{repo}/-/releases/{release['id']}", token, data=data)


def seed_feed(repo, feed, token, platform):
    # Multiple platforms can finish their first build concurrently. Never replace
    # a file that another job has already initialized with a newer version.
    names = asset_names(feed)
    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        base = "v" + LAST_SHARED
        for other in PLATFORMS:
            if other == platform or set(files_for(other)) <= names:
                continue
            for name in (*files_for(other), "SHA256SUMS"):
                (directory / name).write_bytes(download(repo, base, name))
            check_package(directory, other, LAST_SHARED, require_archive_manifest=False)
            for name in files_for(other):
                if name in names:
                    continue
                try:
                    upload(repo, feed["id"], FEED, directory / name, name, token, overwrite=False)
                except ApiError as error:
                    if error.status_code not in (400, 409, 422) or name not in asset_names(find_release(repo, FEED, token)):
                        raise
            # Carry the signed first-install manifest along when the shared
            # release already provides one; older shared releases may not have it.
            archive_manifest = archive_manifest_for(other)
            if archive_manifest in asset_names(feed):
                continue
            try:
                data = download(repo, base, archive_manifest)
            except (urllib.error.URLError, TimeoutError):
                print(f"no {archive_manifest} in {base}, skipping", flush=True)
                continue
            (directory / archive_manifest).write_bytes(data)
            try:
                upload(repo, feed["id"], FEED, directory / archive_manifest, archive_manifest, token, overwrite=False)
            except ApiError as error:
                if error.status_code not in (400, 409, 422) or archive_manifest not in asset_names(find_release(repo, FEED, token)):
                    raise


def asset_hashes(release, names):
    hashes = {a["name"]: a["hash_value"].lower() for a in release["assets"]
              if a["name"] in names and a.get("hash_algo") == "sha256"
              and re.fullmatch("[a-fA-F0-9]{64}", a.get("hash_value", ""))}
    if set(hashes) != set(names):
        raise SystemExit("Missing assets or SHA256 metadata")
    return hashes


def sync_feed_index(repo, token, feed):
    # A different platform can finish during our upload. Re-read after writing
    # so the last writer always indexes all currently published packages.
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "SHA256SUMS"
        for _ in range(5):
            release = find_release(repo, FEED, token)
            present = asset_names(release)
            names = [name for p in PLATFORMS for name in files_for(p)]
            # Archive manifests are indexed only once they exist in the feed, so a
            # platform that has not been re-released yet cannot break the index.
            names += [archive_manifest_for(p) for p in PLATFORMS if archive_manifest_for(p) in present]
            # Same rule for SBOM / provenance records.
            names += [name for p in PLATFORMS for name in attestation_for(p) if name in present]
            hashes = asset_hashes(release, names)
            path.write_bytes("".join(f"{hashes[n]}  {n}\n" for n in sorted(names)).encode("ascii"))
            upload(repo, feed["id"], FEED, path, path.name, token)
            after = find_release(repo, FEED, token)
            actual = asset_hashes(after, [path.name])[path.name]
            if asset_hashes(after, names) == hashes and actual == hashlib.sha256(path.read_bytes()).hexdigest():
                return
            time.sleep(1)
    raise SystemExit("Stable release changed during SHA256SUMS upload")


def update_feed(repo, token, tag, directory, platform, version):
    archive, binary, manifest = files_for(platform)
    archive_manifest = archive_manifest_for(platform)
    target = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
    feed = ensure_release(repo, FEED, "Wushang Agent", "各平台最新正式版，版本号独立更新。", target, token)
    if manifest in asset_names(feed):
        previous = download(repo, FEED, manifest)
        fields = previous[64:].decode("ascii").split()
        if len(fields) != 5 or fields[:2] != ["wushang-v1", platform]:
            raise SystemExit("Invalid current update manifest")
        if version_key(fields[2]) > version_key(version):
            print(f"Skipping superseded update {tag}")
            return

    # Clients up to 2.2.6 always fetch /download/vX.Y.Z/<platform>.bin.
    # Two platforms can reach X.Y.Z at different commits. Only add the matching binary.
    compat = "v" + version
    legacy = ensure_release(repo, compat, f"Agent {compat} · 旧版更新兼容",
                            "供旧版客户端自动更新使用。各平台安装包见对应平台的正式发布。", target, token,
                            prerelease=True)
    upload(repo, legacy["id"], compat, directory / binary, binary, token)
    publish(repo, legacy, token, prerelease=True)
    if download(repo, compat, binary) != (directory / binary).read_bytes():
        raise SystemExit(f"Compatibility download mismatch for {binary}")

    if download(repo, tag, binary) != (directory / binary).read_bytes():
        raise SystemExit(f"Platform download mismatch for {binary}")
    seed_feed(repo, feed, token, platform)
    # Advertise the signed update only after the two versioned downloads exist.
    for name in (archive, binary, manifest, archive_manifest, *attestation_for(platform)):
        upload(repo, feed["id"], FEED, directory / name, name, token)
    sync_feed_index(repo, token, feed)
    publish(repo, feed, token, latest=True)
    print(f"Updated {platform} to {version} in {FEED}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tag", required=True, help="例如 linux-v2.2.7")
    parser.add_argument("--dir", required=True, help="产物目录，例如 dist/v2.1.6")
    parser.add_argument("--repo", default=os.environ.get("CNB_REPO_SLUG", "runner_action/wushang-agent"))
    parser.add_argument("--token", default=os.environ.get("CNB_API_TOKEN") or os.environ.get("CNB_TOKEN", ""))
    parser.add_argument("--name", help="Release 标题，默认 Wushang Agent <tag>")
    parser.add_argument("--body", help="Release 说明")
    parser.add_argument("--body-file", help="从文件读取 Release 说明")
    parser.add_argument("--target", help="创建 Release 时指向的 ref，默认 refs/tags/<tag>")
    parser.add_argument("--expect", default="", help="本次发布的目标平台")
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

    platform = None
    directory = Path(args.dir)
    if not (args.prerelease or args.draft):
        platform, version = parse_tag(args.tag)
        if not platform or args.expect != platform or versions()[platform] != version:
            raise SystemExit("Tag, selected platform and version must agree")
        if version_key(version) <= version_key(LAST_SHARED):
            raise SystemExit("Refusing to overwrite a shared release")
        files = [*files_for(platform), archive_manifest_for(platform), *attestation_for(platform), "SHA256SUMS"]
        # A formal release must prove both signatures against the key the agent
        # binary trusts, not just carry well-formed metadata.
        check_package(directory, platform, version, require_attestation=True, verify_signatures=True)
    elif args.tag == FEED or args.tag.startswith(("v", "windows-v", "linux-v", "openwrt-v")):
        raise SystemExit("Reserved release tag")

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
        upload(args.repo, release_id, args.tag, directory / filename, filename, args.token)
    if args.draft:
        return 0
    remote = find_release(args.repo, args.tag, args.token)
    if not remote or not set(files) <= asset_names(remote):
        raise SystemExit("Incomplete release")
    if platform:
        hashes = asset_hashes(remote, files)
        for name in files:
            if hashlib.sha256((directory / name).read_bytes()).hexdigest() != hashes[name]:
                raise SystemExit(f"Published checksum mismatch for {name}")
    publish(args.repo, remote, args.token, prerelease=args.prerelease, body=custom_body)
    if platform:
        update_feed(args.repo, args.token, args.tag, directory, platform, version)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
