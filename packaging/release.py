#!/usr/bin/env python3
"""Build and verify independently versioned platform releases via release.ps1."""
import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from platform_versions import (ALIASES, LAST_SHARED, PLATFORMS, SEMVER_RE, VERSIONS,
                               parse_tag, release_tag, version_key, versions)


GH_API = os.environ.get("GITHUB_API", "https://api.github.com")
UPDATE_SLUG = "CyL-Cly/wushang-agent"
# Allow the full 120-minute build plus signing and verification.
DEFAULT_TIMEOUT_MIN = 135
ARCHIVE_EXT = {"windows-amd64": "zip"}

REPO_ROOT = Path(__file__).resolve().parent.parent


def configure_stdio():
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass


def die(msg, code=1):
    print(f"[错误] {msg}", file=sys.stderr, flush=True)
    raise SystemExit(code)


def info(msg):
    print(msg, flush=True)


def run_cmd(args, cwd=None, check=True, input_text=None, env=None, capture=True):
    result = subprocess.run(
        args,
        cwd=str(cwd or REPO_ROOT),
        input=input_text,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=env,
        capture_output=capture,
    )
    if check and result.returncode != 0:
        detail = ((result.stderr or "") + "\n" + (result.stdout or "")).strip() if capture else ""
        suffix = f"\n{detail}" if detail else ""
        raise RuntimeError(f"命令失败 (exit {result.returncode}): {' '.join(args)}{suffix}")
    return result


def run_git(*args, check=True, capture=True):
    return run_cmd(["git", "-C", str(REPO_ROOT), *args], check=check, capture=capture)


def normalize_tag(value, platform=None):
    tag = value.strip()
    if SEMVER_RE.fullmatch(tag) or (tag.startswith("v") and SEMVER_RE.fullmatch(tag[1:])):
        version = tag.lstrip("v")
        tag = release_tag(platform, version) if platform and version_key(version) > version_key(LAST_SHARED) else f"v{version}"
    try:
        selected, version = parse_tag(tag)
    except ValueError as exc:
        die(str(exc))
    if platform and platform != selected and selected:
        die(f"{tag} 与选择的平台 {platform} 不匹配")
    return tag, version


def bump_semver(current, spec):
    if spec == "current":
        return current
    if SEMVER_RE.match(spec):
        return spec
    if spec.startswith("v") and SEMVER_RE.match(spec[1:]):
        return spec[1:]
    m = SEMVER_RE.match(current)
    if not m:
        die(f"当前 packaging/versions.json 版本不是合法 SemVer: {current!r}")
    major, minor, patch = (int(m.group(1)), int(m.group(2)), int(m.group(3)))
    if spec == "patch":
        return f"{major}.{minor}.{patch + 1}"
    if spec == "minor":
        return f"{major}.{minor + 1}.0"
    if spec == "major":
        return f"{major + 1}.0.0"
    die(f"无法识别的版本参数: {spec!r}（支持 X.Y.Z、patch、minor、major、current）")


def parse_remote_slug(remote_url):
    text = remote_url.strip()
    # HTTPS/HTTP: https://host/owner/repo(.git)
    m = re.match(r"^https?://[^/]+/(.+?)(?:\.git)?/?$", text)
    if m:
        return m.group(1)
    # SSH: git@host:owner/repo(.git) or ssh://git@host/owner/repo(.git)
    m = re.match(r"^ssh://[^/]+/(.+?)(?:\.git)?/?$", text)
    if m:
        return m.group(1)
    m = re.match(r"^[^@]+@[^:]+:(.+?)(?:\.git)?/?$", text)
    if m:
        return m.group(1)
    die(f"无法从 remote URL 解析仓库路径: {remote_url!r}")


def get_remote_slug(remote_name):
    res = run_git("remote", "get-url", remote_name, check=False)
    if res.returncode != 0 or not res.stdout.strip():
        die(f"未找到 git remote: {remote_name}")
    return parse_remote_slug(res.stdout.strip())


def git_credential(host):
    try:
        res = subprocess.run(
            ["git", "credential", "fill"],
            input=f"protocol=https\nhost={host}\n\n",
            text=True,
            encoding="utf-8",
            errors="replace",
            capture_output=True,
            timeout=15,
        )
    except Exception:
        return ""
    if res.returncode != 0:
        return ""
    for line in res.stdout.splitlines():
        if line.startswith("password="):
            return line.split("=", 1)[1].strip()
    return ""


def get_gh_token():
    tok = os.environ.get("GH_TOKEN", "").strip() or os.environ.get("GITHUB_TOKEN", "").strip()
    if tok:
        return tok
    gh = shutil.which("gh")
    if gh:
        try:
            res = subprocess.run(
                [gh, "auth", "token"],
                text=True,
                encoding="utf-8",
                errors="replace",
                capture_output=True,
                timeout=10,
            )
            if res.returncode == 0 and res.stdout.strip():
                return res.stdout.strip()
        except Exception:
            pass
    return git_credential("github.com")


def find_openssl():
    found = shutil.which("openssl")
    if found:
        return found
    candidates = [
        Path(r"C:\app\Git\usr\bin\openssl.exe"),
        Path(r"C:\Program Files\Git\usr\bin\openssl.exe"),
    ]
    git_exe = shutil.which("git")
    if git_exe:
        git_path = Path(git_exe).resolve()
        for parent in (git_path.parent.parent, git_path.parent.parent.parent):
            candidates.append(parent / "usr" / "bin" / "openssl.exe")
    for cand in candidates:
        if cand.is_file():
            return str(cand)
    return ""


def extract_update_pubkey_pem():
    path = REPO_ROOT / "src" / "app" / "update.cpp"
    text = path.read_text(encoding="utf-8")
    m = re.search(
        r'"(-----BEGIN PUBLIC KEY-----.*?-----END PUBLIC KEY-----(?:\\n|\n)?)"',
        text,
        re.DOTALL,
    )
    if not m:
        die("无法在 src/app/update.cpp 中找到 Ed25519 公钥")
    parts = re.findall(r'"([^"]*)"', m.group(0))
    pem = "".join(parts).replace("\\n", "\n")
    if not pem.endswith("\n"):
        pem += "\n"
    return pem


def http_request(method, url, headers=None, data=None, raw=None, timeout=30, retries=2):
    hdrs = dict(headers or {})
    body = None
    if data is not None:
        body = json.dumps(data).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    elif raw is not None:
        body = raw
    for attempt in range(retries + 1):
        req = urllib.request.Request(url, data=body, headers=hdrs, method=method)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return resp.status, resp.read()
        except urllib.error.HTTPError as err:
            payload = err.read()
            if err.code in {429, 500, 502, 503, 504} and attempt < retries:
                time.sleep(1.5 * (attempt + 1))
                continue
            return err.code, payload
        except (urllib.error.URLError, TimeoutError):
            if attempt < retries:
                time.sleep(1.5 * (attempt + 1))
                continue
            raise
    return 0, b""


def gh_json(method, path, token, data=None, timeout=20):
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "wushang-release",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    status, body = http_request(method, f"{GH_API}{path}", headers=headers, data=data, timeout=timeout)
    parsed = None
    if body:
        try:
            parsed = json.loads(body.decode("utf-8", "replace"))
        except ValueError:
            parsed = body.decode("utf-8", "replace")
    return status, parsed


def parse_porcelain_status():
    res = run_git("status", "--porcelain=v1", "-uall")
    tracked = []
    untracked = []
    for line in res.stdout.splitlines():
        if len(line) < 3:
            continue
        code = line[:2]
        path = line[3:]
        if code == "??":
            untracked.append(path)
        else:
            tracked.append((code, path))
    return tracked, untracked


def tag_exists_local(tag):
    res = run_git("rev-parse", "-q", "--verify", f"refs/tags/{tag}", check=False)
    return res.returncode == 0


def tag_exists_remote(remote, tag):
    res = run_git("ls-remote", "--tags", remote, f"refs/tags/{tag}", check=False)
    if res.returncode != 0:
        die(f"无法查询远端 {remote} 的 tag 列表:\n{res.stderr.strip()}")
    return bool(res.stdout.strip())


def previous_semver_tag(platform, ref="HEAD", exclude_tag=None):
    res = run_git("tag", "--merged", ref)
    candidates = []
    for tag in res.stdout.splitlines():
        if tag == exclude_tag:
            continue
        try:
            selected, version = parse_tag(tag)
        except ValueError:
            continue
        if selected is None or selected == platform:
            candidates.append((version_key(version), tag))
    return max(candidates)[1] if candidates else None


def generate_notes(tag, ref="HEAD"):
    platform, _ = parse_tag(tag)
    prev = previous_semver_tag(platform, ref=ref, exclude_tag=tag)
    rev_range = f"{prev}..{ref}" if prev else ref
    res = run_git("log", rev_range, "--no-merges", "--pretty=format:%s (%h)", check=False)
    lines = []
    if res.returncode == 0:
        for raw in res.stdout.splitlines():
            s = raw.strip()
            if not s:
                continue
            if s.startswith("chore: checkpoint") or s.startswith("chore(release):"):
                continue
            lines.append(f"- {s}")
    if not lines:
        return f"Wushang Agent {tag}"
    header = f"## Wushang Agent {tag}"
    if prev:
        header += f" (since {prev})"
    return header + "\n\n" + "\n".join(lines)


def fetch_gh_run_state(gh_slug, tag, token, target_sha=None):
    status, data = gh_json("GET", f"/repos/{gh_slug}/actions/workflows/release.yml/runs?per_page=10", token)
    if status != 200 or not isinstance(data, dict):
        return None, f"GitHub API HTTP {status}"
    match = None
    for run in data.get("workflow_runs") or []:
        if run.get("head_branch") == tag and (not target_sha or run.get("head_sha") == target_sha):
            match = run
            break
    if not match:
        return None, "等待触发"
    run_id = match.get("id")
    step_desc = ""
    if match.get("status") != "completed" and run_id:
        jcode, jdata = gh_json("GET", f"/repos/{gh_slug}/actions/runs/{run_id}/jobs", token)
        if jcode == 200 and isinstance(jdata, dict):
            for job in jdata.get("jobs") or []:
                for step in job.get("steps") or []:
                    if step.get("status") == "in_progress":
                        step_desc = step.get("name") or ""
                        break
                if step_desc:
                    break
    return {
        "id": run_id,
        "run_number": match.get("run_number"),
        "status": match.get("status") or "queued",
        "conclusion": match.get("conclusion"),
        "step": step_desc,
        "url": match.get("html_url") or f"https://github.com/{gh_slug}/actions",
    }, ""


def watch_release(tag, slug, token, target_sha=None, timeout_min=DEFAULT_TIMEOUT_MIN, poll_sec=15):
    platform, _ = parse_tag(tag)
    if platform in (None, "windows-amd64"):
        return True
    deadline = time.monotonic() + timeout_min * 60
    while True:
        run, error = fetch_gh_run_state(slug, tag, token, target_sha)
        if run:
            info(f"{tag} {run['url']} {run['status']} {run['step']}")
            if run["status"] == "completed":
                return run["conclusion"] == "success"
        else:
            info(f"{tag}: {error}")
        if time.monotonic() >= deadline:
            die(f"等待 GitHub Actions 超时，可使用 -Watch {tag} 继续")
        time.sleep(poll_sec)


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


def verify_manifest_signature(path, openssl=None):
    """A manifest is 64 raw signature bytes followed by the signed metadata."""
    blob = path.read_bytes()
    if not 64 < len(blob) <= 512:
        raise SystemExit(f"{path.name} is too short to contain a signature")
    openssl = openssl or find_openssl() or "openssl"
    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        (directory / "sig").write_bytes(blob[:64])
        (directory / "meta").write_bytes(blob[64:])
        (directory / "pub.pem").write_text(extract_update_pubkey_pem(), encoding="ascii")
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


def package_names(platform):
    return (*files_for(platform), archive_manifest_for(platform), *attestation_for(platform), "SHA256SUMS")


def get_release(slug, token, ref):
    status, data = gh_json("GET", f"/repos/{slug}/releases/{ref}", token)
    if status == 404:
        return None
    if status != 200 or not isinstance(data, dict):
        die(f"GitHub Release {ref} 查询失败 (HTTP {status})")
    return data


def download_asset(slug, tag, name):
    path = "latest/download" if tag == "latest" else f"download/{tag}"
    url = f"https://github.com/{slug}/releases/{path}/{name}"
    status, blob = http_request("GET", url, timeout=180)
    if status != 200:
        die(f"下载 {url} 失败 (HTTP {status})")
    return blob


def read_feed(slug, latest, directory):
    """Only signed metadata is carried forward. All payloads stay at immutable version tags."""
    feed = {}
    if not latest:
        return feed
    names = {asset["name"] for asset in latest["assets"]}
    for platform in PLATFORMS:
        pair = (files_for(platform)[2], archive_manifest_for(platform))
        if names.isdisjoint(pair):
            continue
        if not set(pair) <= names:
            die(f"GitHub latest 缺少 {platform} 的配套签名清单")
        for name, magic in zip(pair, ("wushang-v1", "wushang-archive-v1")):
            path = directory / name
            path.write_bytes(download_asset(slug, latest["tag_name"], name))
            verify_manifest_signature(path)
            fields = path.read_bytes()[64:].decode("ascii").split()
            if len(fields) != 5 or fields[:2] != [magic, platform]:
                die(f"GitHub latest 清单平台不匹配: {name}")
            version_key(fields[2])
            if feed.setdefault(platform, fields[2]) != fields[2]:
                die(f"GitHub latest 清单版本不一致: {platform}")
    return feed


def publish(slug, token, tag, notes, directory):
    platform, version = parse_tag(tag)
    if not platform or versions()[platform] != version:
        die(f"标签 {tag} 与源码版本不一致")
    check_package(directory, platform, version, require_attestation=True, verify_signatures=True)
    with tempfile.TemporaryDirectory() as tmp:
        feed_dir = Path(tmp)
        latest = get_release(slug, token, "latest")
        feed = read_feed(slug, latest, feed_dir)
        if platform in feed and version_key(feed[platform]) > version_key(version):
            die(f"{platform} 已发布更新版本，拒绝回退")
        files = [directory / name for name in package_names(platform)]
        files.extend(p for p in feed_dir.iterdir() if p.name not in package_names(platform))
        upload_github_release_assets(slug, tag, notes, files, token, latest)


def upload_github_release_assets(gh_slug, tag, notes, files, token, latest):
    if not token:
        die("缺少 GitHub token")
    base = f"/repos/{gh_slug}/releases"
    rel = get_release(gh_slug, token, f"tags/{tag}")
    if rel is None:
        # By-tag lookup may omit drafts. Resume interrupted uploads without
        # changing any previously published release.
        st, releases = gh_json("GET", base + "?per_page=100", token)
        if st != 200:
            die(f"查询 GitHub 草稿失败 (HTTP {st})")
        rel = next((r for r in releases if r["tag_name"] == tag), None)
    if rel is None:
        st, rel = gh_json("POST", base, token, data={
            "tag_name": tag, "name": tag, "body": notes, "draft": True, "prerelease": False,
        })
        if st != 201 or not isinstance(rel, dict):
            die(f"创建 GitHub 草稿失败 (HTTP {st})")
    if not rel["draft"]:
        die(f"{tag} 已发布，禁止替换资产")
    existing_assets = {a.get("name"): a for a in (rel.get("assets") or [])}
    upload_base = (rel.get("upload_url") or "").split("{", 1)[0]
    if not upload_base.startswith("https://uploads.github.com/"):
        die(f"GitHub Release 未返回 upload_url: {rel}")

    for path in files:
        name = path.name
        if name in existing_assets:
            digest = "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()
            if existing_assets[name].get("digest") != digest:
                die(f"Refusing to replace published asset {name}; release a new version")
            info(f"Already uploaded and digest verified: {name}")
            continue
        query = urllib.parse.urlencode({"name": name})
        url = f"{upload_base}?{query}"
        raw = path.read_bytes()
        st, resp = http_request(
            "POST",
            url,
            headers={
                "Authorization": f"Bearer {token}",
                "Accept": "application/vnd.github+json",
                "User-Agent": "wushang-release",
                "Content-Type": "application/octet-stream",
            },
            raw=raw,
            timeout=300,
        )
        if st not in (200, 201):
            die(f"上传 GitHub 资产 {name} 失败 (HTTP {st}): {resp.decode('utf-8', 'replace')[:300]}")
        info(f"已上传 GitHub 资产: {name} ({len(raw)} bytes)")


    current = get_release(gh_slug, token, "latest")
    if (current or {}).get("id") != (latest or {}).get("id"):
        die("上传期间 GitHub latest 已改变，保留草稿，请重新发布")
    st, _ = gh_json("PATCH", f"{base}/{rel['id']}", token, data={
        "draft": False, "prerelease": False, "make_latest": "true",
    })
    if st != 200:
        die(f"发布 GitHub Release 失败 (HTTP {st})")


def build_sign_upload_local_windows(tag, version, notes, gh_slug, gh_token):
    openssl = find_openssl()
    if not openssl:
        die("未找到 openssl（本地签名需要 OpenSSL）")
    key_path = REPO_ROOT / ".signature" / "update-ed25519.pem"
    if not key_path.is_file():
        die(f"未找到本地签名私钥: {key_path}")

    info(f"\n=== 本地构建并签名 Windows 包 ({tag}) ===")
    run_cmd(["cmd", "/c", "build.cmd"], capture=False)

    dist_ver = REPO_ROOT / "dist" / f"v{version}"
    dist_ver.mkdir(parents=True, exist_ok=True)
    win_zip = REPO_ROOT / "dist" / "wushang-agent-windows-amd64.zip"
    if not win_zip.is_file():
        die(f"未找到构建产物: {win_zip}")
    shutil.copy2(win_zip, dist_ver / win_zip.name)

    run_cmd(
        [
            "powershell",
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            str(REPO_ROOT / "packaging" / "sign-release.ps1"),
            "-Version",
            version,
            "-Platforms",
            "windows-amd64",
            "-KeyPath",
            str(key_path),
            "-OpenSSL",
            openssl,
        ],
        capture=False,
    )

    run_cmd(
        [
            sys.executable,
            str(REPO_ROOT / "packaging" / "sbom.py"),
            "--platform",
            "windows-amd64",
            "--version",
            version,
            "--dir",
            str(dist_ver),
            "--tag",
            tag,
        ],
        capture=False,
    )

    publish(gh_slug, gh_token, tag, notes, dist_ver)


def verify_release(tag, slug, token):
    platform, version = parse_tag(tag)
    rel = get_release(slug, token, f"tags/{tag}")
    if not rel or rel["draft"] or rel["prerelease"]:
        die(f"未找到 GitHub 正式版 {tag}")
    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        for target in ([platform] if platform else PLATFORMS):
            names = package_names(target) if platform else (*files_for(target), "SHA256SUMS")
            for name in names:
                (directory / name).write_bytes(download_asset(slug, tag, name))
            check_package(directory, target, version, require_archive_manifest=bool(platform),
                          require_attestation=bool(platform), verify_signatures=True)
        if platform:
            latest = get_release(slug, token, "latest")
            feed = read_feed(slug, latest, directory)
            if platform not in feed or version_key(feed[platform]) < version_key(version):
                die(f"GitHub latest 未包含 {tag} 或更高版本")
            for name in (files_for(platform)[2], archive_manifest_for(platform)):
                blob = (directory / name).read_bytes()
                if blob != download_asset(slug, "latest", name):
                    die(f"GitHub latest/download/{name} 与正式版清单不一致")
                if feed[platform] == version and blob != download_asset(slug, tag, name):
                    die(f"{tag} 与 latest 的签名清单不一致")
    info(f"[OK] https://github.com/{slug}/releases/tag/{tag}")
    return True


def parse_args(argv):
    parser = argparse.ArgumentParser(
        description="Wushang Agent 一键发布工具（GitHub Actions 构建 Linux+OpenWrt，本机构建 Windows）"
    )
    parser.add_argument("--platform", type=str.lower, choices=["all", *ALIASES, *PLATFORMS], default="all",
                        help="指定发布平台，默认各平台独立递增并发布")
    parser.add_argument("version", nargs="?", help="目标版本：X.Y.Z / patch / minor / major / current")
    parser.add_argument("-y", "--yes", action="store_true", help="跳过交互确认直接发布")
    parser.add_argument("--dry-run", action="store_true", help="仅执行预检并展示计划，不做任何修改或推送")
    parser.add_argument("--local-windows", action="store_true", help="本地构建并签名 Windows 包并直接上传，加速发布")
    parser.add_argument("--no-wait", action="store_true", help="推送 tag 后立即退出，不等待 CI 完成")
    parser.add_argument("--watch", metavar="TAG", help="接管并监控已推送 tag 的 CI 与 Release 状态")
    parser.add_argument("--verify", metavar="TAG", help="仅对指定已有 Release 做端到端验收与验签")
    parser.add_argument("--notes", help="自定义 Release 说明文本")
    parser.add_argument("--notes-file", help="从文件读取自定义 Release 说明")
    parser.add_argument("--allow-dirty", action="store_true", help="允许存在未提交的已跟踪修改（仍只提交 packaging/versions.json）")
    parser.add_argument("--allow-branch", action="store_true", help="允许在非 main 分支执行发布")
    parser.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT_MIN, help="等待 CI 超时分钟数（默认 %(default)s）")
    parser.add_argument("--poll", type=int, default=15, help="轮询间隔秒数（默认 15）")
    parser.add_argument("--publish", metavar="TAG", help="从 GitHub Actions 发布已签名的平台产物")
    parser.add_argument("--gh-remote", default="origin", help="GitHub git remote 名称（默认 origin）")
    return parser.parse_args(argv)


def plan_versions(current, platforms, spec):
    plan = {}
    for platform in platforms:
        old = current[platform]
        prev = previous_semver_tag(platform)
        floor = parse_tag(prev)[1] if prev else LAST_SHARED
        default = "current" if version_key(old) > version_key(floor) else "patch"
        version = bump_semver(old, spec or default)
        if version_key(version) < version_key(old) or version_key(version) <= version_key(floor):
            die(f"{platform} 的目标版本 {version} 必须高于已发布的 {floor}，且不能降低源码版本 {old}")
        plan[platform] = version
    return plan


def windows_local_policy(platform, existing=False):
    """Windows releases always use the local workstation; no CI compiler."""
    return platform == "windows-amd64" or (platform is None and not existing)


def main(argv=None):
    configure_stdio()
    args = parse_args(argv if argv is not None else sys.argv[1:])

    platform = ALIASES.get(args.platform, args.platform) if args.platform != "all" else None
    if args.verify or args.watch:
        tag, version = normalize_tag(args.verify or args.watch, platform)
        platform, _ = parse_tag(tag)
    if args.local_windows and platform and platform != "windows-amd64":
        die("--local-windows 仅适用于 Windows 发布")
    # Windows builds are always local, including an all-platform release or
    # recovery of an existing Windows tag. The old flag remains accepted.
    args.local_windows = windows_local_policy(platform, bool(args.watch or args.verify))

    gh_slug = get_remote_slug(args.gh_remote)
    if gh_slug != UPDATE_SLUG:
        die(f"GitHub 远端必须对应更新仓库 {UPDATE_SLUG}")
    gh_token = get_gh_token()
    if args.verify:
        return 0 if verify_release(tag, gh_slug, gh_token) else 1
    if not gh_token and not args.dry_run:
        die("缺少 GitHub token")
    if args.publish:
        tag = args.publish
        platform, version = parse_tag(tag)
        if platform not in (ALIASES["linux"], ALIASES["openwrt"]) or os.environ.get("GITHUB_REF") != f"refs/tags/{tag}":
            die("仅允许从匹配的 Linux 或 OpenWrt 标签发布")
        notes = run_git("tag", "-l", "--format=%(contents)", tag).stdout.strip()
        publish(gh_slug, gh_token, tag, notes or tag, REPO_ROOT / "dist" / f"v{version}")
        return 0
    if args.watch:
        sha = run_git("rev-list", "-n", "1", tag, check=False).stdout.strip()
        if args.local_windows:
            existing = get_release(gh_slug, gh_token, f"tags/{tag}")
            if not existing or existing["draft"]:
                if not sha or run_git("rev-parse", "HEAD").stdout.strip() != sha or versions()[platform] != version:
                    die(f"本机源码与 {tag} 不一致，拒绝构建")
                if parse_porcelain_status()[0]:
                    die("恢复发布前请清理已跟踪文件的修改")
                notes = run_git("tag", "-l", "--format=%(contents)", tag).stdout.strip()
                build_sign_upload_local_windows(tag, version, notes or tag, gh_slug, gh_token)
        if not watch_release(tag, gh_slug, gh_token, sha, args.timeout, args.poll):
            return 1
        return 0 if verify_release(tag, gh_slug, gh_token) else 1

    # --- 标准发布流程 ---
    info("=== 预检 ===")
    info(f"GitHub remote: {args.gh_remote} ({gh_slug})")

    branch = run_git("branch", "--show-current").stdout.strip()
    if branch != "main" and not args.allow_branch:
        die(f"当前分支是 {branch!r}，请切回 main 或显式传入 --allow-branch")
    info(f"[OK] 当前分支: {branch}")

    tracked, untracked = parse_porcelain_status()
    if tracked:
        preview = "\n".join(f"  {code} {path}" for code, path in tracked[:15])
        if len(tracked) > 15:
            preview += f"\n  ... 共 {len(tracked)} 项"
        if not args.allow_dirty:
            die(f"工作区存在未提交的已跟踪修改，请先提交/清理，或传入 --allow-dirty：\n{preview}")
        info(f"[提示] 忽略 {len(tracked)} 个已跟踪未提交修改（发布提交仅包含 packaging/versions.json）")
    else:
        info("[OK] 已跟踪文件无未提交修改")
    if untracked:
        info(f"[提示] 检测到 {len(untracked)} 个未跟踪文件（不会被提交）")

    info("正在同步远端引用 (fetch)...")
    run_git("fetch", "--tags", args.gh_remote)
    remote = args.gh_remote
    run_git("fetch", remote, branch)
    cnt = run_git("rev-list", "--left-right", "--count", f"HEAD...{remote}/{branch}")
    ahead, behind = map(int, cnt.stdout.split())
    if behind:
        die(f"本地 HEAD 落后 {remote}/{branch} 共 {behind} 个提交，请先同步")
    info(f"[OK] 与 {remote}/{branch} 关系: 领先 {ahead}, 落后 0")

    if args.local_windows:
        if not gh_token or not find_openssl() or not (REPO_ROOT / ".signature" / "update-ed25519.pem").is_file():
            die("--local-windows 需要 GitHub token、OpenSSL 和签名私钥")
    if not args.dry_run and run_git("status", "--porcelain", "--", "packaging/versions.json").stdout.strip():
        die("请先提交 packaging/versions.json 的本地修改")

    platforms = [platform] if platform else PLATFORMS
    current = versions()
    plan = plan_versions(current, platforms, args.version)
    if args.version is None and not (args.yes or args.dry_run):
        for plat in platforms:
            raw = input(f"{plat} 发布版本（默认 {plan[plat]}）: ").strip()
            if raw:
                plan.update(plan_versions(current, [plat], raw))
    notes = args.notes
    if args.notes_file:
        notes = Path(args.notes_file).read_text(encoding="utf-8-sig")
    releases = {}
    info("\n=== 发布计划 ===")
    for plat, version in plan.items():
        tag = release_tag(plat, version)
        if tag_exists_local(tag) or tag_exists_remote(remote, tag):
            die(f"标签已存在: {tag}")
        releases[tag] = (notes if notes is not None else generate_notes(tag)).strip() or f"Wushang Agent {tag}"
        builder = "GitHub Actions" if plat != "windows-amd64" else "本地 Windows"
        info(f"{plat}  {current[plat]} -> {version}  {tag}  [{builder}]")
        info(releases[tag])
    if args.dry_run:
        info("[dry-run] 预检通过，未修改版本或推送。")
        return 0
    if not args.yes and input("\n确认发布以上平台？[y/N]: ").strip().lower() not in ("y", "yes"):
        info("已取消发布。")
        return 0

    updated = {**current, **plan}
    if updated != current:
        VERSIONS.write_bytes((json.dumps(updated, indent=2) + "\n").encode())
        run_git("commit", "--only", "-m", "chore(release): " + ", ".join(releases), "--", "packaging/versions.json")
    for tag, message in releases.items():
        if args.local_windows and parse_tag(tag)[0] == "windows-amd64":
            message += "\n\nWushang-Builder: local-windows"
        run_cmd(["git", "tag", "-a", tag, "--cleanup=verbatim", "-F", "-"], input_text=message + "\n")
    target_sha = run_git("rev-parse", "HEAD").stdout.strip()
    run_git("push", remote, branch, capture=False)
    # Publish local Windows first. Only then start the two parallel Actions builds.
    for tag, notes in releases.items():
        run_git("push", remote, f"refs/tags/{tag}", capture=False)
        if parse_tag(tag)[0] == ALIASES["windows"]:
            build_sign_upload_local_windows(tag, plan["windows-amd64"], notes, gh_slug, gh_token)
    if args.no_wait:
        return 0
    success = True
    for tag in releases:
        if not watch_release(tag, gh_slug, gh_token, target_sha, args.timeout, args.poll):
            success = False
        else:
            verify_release(tag, gh_slug, gh_token)
    return 0 if success else 1


if __name__ == "__main__":
    sys.exit(main())
