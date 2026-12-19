#!/usr/bin/env python3
"""Wushang Agent 一键发布工具。

完整流程：
  1. 预检：分支、工作区脏文件、双端 remote（cnb / origin）同步、tag 冲突、凭证与签名环境；
  2. 版本号：更新 CMakeLists.txt（若变更）并仅提交 CMakeLists.txt；
  3. 更新说明：自动从上一版 tag 到 HEAD 生成 changelog（支持 --notes / --notes-file 覆盖）；
  4. 打附注 tag 并推送 main 与 tag 到 cnb + origin；
  5. 可选 --local-windows：本地构建 + 签名 windows-amd64 并上传 CNB / GitHub Release；
  6. 实时轮询 CNB（Linux + OpenWrt）与 GitHub Actions（Windows）构建状态及 Release 状态；
  7. 端到端验收：资产完整性、SHA256SUMS、Ed25519 .manifest 验签与 latest/download 可达性。

仅依赖 Python 3 标准库。推荐通过仓库根目录的 .\\release.ps1 调用。
"""
import argparse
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

CNB_API = os.environ.get("CNB_API", "https://api.cnb.cool")
CNB_WEB = os.environ.get("CNB_WEB", "https://cnb.cool")
GH_API = os.environ.get("GITHUB_API", "https://api.github.com")
ARCHIVE_EXT = {"windows-amd64": "zip"}
SEMVER_RE = re.compile(r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$")
CMAKE_VERSION_RE = re.compile(
    r"^(project\(wushang_agent VERSION )(\d+\.\d+\.\d+)( LANGUAGES\b)",
    re.MULTILINE,
)
DEFAULT_UPDATE_SLUG = "runner_action/wushang-agent"
TERMINAL_CNB = {"success", "error", "cancel", "cancelled", "failed", "failure"}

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


def normalize_tag(value):
    text = value.strip()
    if text.startswith("v"):
        version = text[1:]
    else:
        version = text
    if not SEMVER_RE.match(version):
        die(f"无效的版本号/标签: {value!r}（需要 X.Y.Z 或 vX.Y.Z）")
    return f"v{version}", version


def bump_semver(current, spec):
    if spec == "current":
        return current
    if SEMVER_RE.match(spec):
        return spec
    if spec.startswith("v") and SEMVER_RE.match(spec[1:]):
        return spec[1:]
    m = SEMVER_RE.match(current)
    if not m:
        die(f"当前 CMakeLists.txt 版本不是合法 SemVer: {current!r}")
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


def get_cnb_token():
    return (
        os.environ.get("CNB_API_TOKEN", "").strip()
        or os.environ.get("CNB_TOKEN", "").strip()
        or git_credential("cnb.cool")
    )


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


def read_platforms():
    path = REPO_ROOT / "packaging" / "release-platforms.txt"
    text = path.read_text(encoding="utf-8").strip()
    items = [item.strip() for item in text.split(",") if item.strip()]
    if not items:
        die(f"{path} 为空")
    return items


def read_cmake_version():
    path = REPO_ROOT / "CMakeLists.txt"
    content = path.read_text(encoding="utf-8")
    m = CMAKE_VERSION_RE.search(content)
    if not m:
        die("无法在 CMakeLists.txt 中读取 project(wushang_agent VERSION ... LANGUAGES ...)")
    return m.group(2)


def write_cmake_version(new_version):
    path = REPO_ROOT / "CMakeLists.txt"
    raw = path.read_bytes()
    newline_crlf = b"\r\n" in raw
    text = raw.decode("utf-8")
    updated, count = CMAKE_VERSION_RE.subn(rf"\g<1>{new_version}\g<3>", text, count=1)
    if count != 1:
        die("更新 CMakeLists.txt 版本号失败")
    if newline_crlf:
        updated = updated.replace("\r\n", "\n").replace("\n", "\r\n")
    else:
        updated = updated.replace("\r\n", "\n")
    path.write_bytes(updated.encode("utf-8"))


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


def extract_update_base_slug():
    path = REPO_ROOT / "src" / "app" / "update.cpp"
    try:
        text = path.read_text(encoding="utf-8")
        m = re.search(r"https://cnb\.cool/([^/]+/[^/]+)/-/releases/", text)
        if m:
            return m.group(1)
    except Exception:
        pass
    return DEFAULT_UPDATE_SLUG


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
        except urllib.error.URLError:
            if attempt < retries:
                time.sleep(1.5 * (attempt + 1))
                continue
            raise
    return 0, b""


def cnb_json(method, path, token, data=None, timeout=20):
    headers = {"Accept": "application/vnd.cnb.api+json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    status, body = http_request(method, f"{CNB_API}{path}", headers=headers, data=data, timeout=timeout)
    parsed = None
    if body:
        try:
            parsed = json.loads(body.decode("utf-8", "replace"))
        except ValueError:
            parsed = body.decode("utf-8", "replace")
    return status, parsed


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


def previous_semver_tag(ref="HEAD", exclude_tag=None):
    res = run_git("tag", "--merged", ref, "--sort=-v:refname", check=False)
    if res.returncode != 0:
        return None
    for line in res.stdout.splitlines():
        t = line.strip()
        if exclude_tag and t == exclude_tag:
            continue
        if t.startswith("v") and SEMVER_RE.match(t[1:]):
            return t
    return None


def generate_notes(target_ver, ref="HEAD"):
    prev = previous_semver_tag(ref=ref, exclude_tag=f"v{target_ver}")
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
        return f"Wushang Agent v{target_ver}"
    header = f"## Wushang Agent v{target_ver}"
    if prev:
        header += f" (since {prev})"
    return header + "\n\n" + "\n".join(lines)


def suggest_version(cmake_ver):
    tag = f"v{cmake_ver}"
    if not tag_exists_local(tag):
        return cmake_ver, "CMakeLists.txt 当前版本尚未打 tag"
    return bump_semver(cmake_ver, "patch"), f"v{cmake_ver} 已存在，建议递增 patch"


def fmt_duration(ms):
    if ms is None:
        return "-"
    sec = max(0, int(round(ms / 1000.0)))
    if sec < 60:
        return f"{sec}s"
    return f"{sec // 60}m{sec % 60:02d}s"


def active_cnb_stage(pipeline):
    for st in pipeline.get("stages") or []:
        if st.get("status") in {"start", "running", "pending"}:
            return st.get("name") or st.get("id") or ""
    return ""


def fetch_cnb_build_state(cnb_slug, tag, token, target_sha=None):
    status, data = cnb_json("GET", f"/{cnb_slug}/-/build/logs?pagesize=15", token)
    if status != 200 or not isinstance(data, dict):
        return None, f"CNB API HTTP {status}"
    match = None
    for item in data.get("data") or []:
        if item.get("targetRef") != tag:
            continue
        if target_sha and item.get("sha") and item.get("sha") != target_sha:
            continue
        if item.get("event") == "tag_push" or match is None:
            match = item
            if item.get("event") == "tag_push":
                break
    if not match:
        return None, "等待触发"
    sn = match.get("sn")
    detail = {}
    st_code, st_data = cnb_json("GET", f"/{cnb_slug}/-/build/status/{sn}", token)
    if st_code == 200 and isinstance(st_data, dict):
        detail = st_data.get("pipelinesStatus") or {}
    pipelines = []
    if detail:
        for pid, pinfo in sorted(detail.items()):
            pipelines.append({
                "name": pinfo.get("name") or pid,
                "status": pinfo.get("status") or "pending",
                "duration": pinfo.get("duration") or 0,
                "stage": active_cnb_stage(pinfo),
            })
    else:
        for pinfo in match.get("pipelines") or []:
            pipelines.append({
                "name": pinfo.get("id") or "pipeline",
                "status": pinfo.get("status") or "pending",
                "duration": pinfo.get("duration") or 0,
                "stage": "",
            })
    return {
        "sn": sn,
        "status": match.get("status") or "pending",
        "duration": match.get("duration") or 0,
        "url": match.get("buildLogUrl") or f"{CNB_WEB}/{cnb_slug}/-/build/logs/{sn}",
        "pipelines": pipelines,
    }, ""


def fetch_gh_run_state(gh_slug, tag, token, target_sha=None):
    status, data = gh_json("GET", f"/repos/{gh_slug}/actions/workflows/release.yml/runs?per_page=10", token)
    if status != 200 or not isinstance(data, dict):
        return None, f"GitHub API HTTP {status}"
    match = None
    for run in data.get("workflow_runs") or []:
        if run.get("head_branch") == tag or (target_sha and run.get("head_sha") == target_sha):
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


def watch_release(tag, cnb_slug, gh_slug, cnb_token, gh_token, target_sha=None,
                  timeout_min=45, poll_sec=15, local_windows=False):
    deadline = time.time() + timeout_min * 60
    info(f"\n=== 监控 {tag} 发布进度（超时 {timeout_min} 分钟，间隔 {poll_sec} 秒）===")
    last_snapshot = ""
    while True:
        cnb_state, cnb_err = fetch_cnb_build_state(cnb_slug, tag, cnb_token, target_sha)
        gh_state, gh_err = fetch_gh_run_state(gh_slug, tag, gh_token, target_sha)
        rel_code, rel_data = cnb_json("GET", f"/{cnb_slug}/-/releases/tags/{tag}", cnb_token)

        lines = []
        if cnb_state:
            p_desc = ", ".join(
                f"{p['name']}={p['status']}"
                + (f"[{p['stage']}]" if p["status"] not in TERMINAL_CNB and p["stage"] else "")
                + f"({fmt_duration(p['duration'])})"
                for p in cnb_state["pipelines"]
            )
            lines.append(f"CNB {cnb_state['sn']}: {cnb_state['status']} ({fmt_duration(cnb_state['duration'])}) | {p_desc}")
        else:
            lines.append(f"CNB: {cnb_err}")

        if gh_state:
            g_status = gh_state["conclusion"] or gh_state["status"]
            extra = f" [{gh_state['step']}]" if gh_state["step"] else ""
            lines.append(f"GH  #{gh_state['run_number']}: {g_status}{extra}")
        else:
            lines.append(f"GH : {gh_err}")

        rel_published = False
        if rel_code == 200 and isinstance(rel_data, dict):
            assets = len(rel_data.get("assets") or [])
            draft = bool(rel_data.get("draft"))
            latest = bool(rel_data.get("is_latest"))
            rel_published = (not draft) and latest
            lines.append(f"CNB Release: draft={draft}, is_latest={latest}, assets={assets}")
        elif rel_code == 404:
            lines.append("CNB Release: 尚未创建")
        else:
            lines.append(f"CNB Release: HTTP {rel_code}")

        snapshot = " | ".join(lines)
        if snapshot != last_snapshot:
            ts = time.strftime("%H:%M:%S")
            info(f"[{ts}] {snapshot}")
            last_snapshot = snapshot

        cnb_done = bool(cnb_state and cnb_state["status"] in TERMINAL_CNB)
        cnb_ok = bool(cnb_state and cnb_state["status"] == "success")
        gh_done = bool(gh_state and gh_state["status"] == "completed")
        gh_ok = bool(gh_state and gh_state["conclusion"] == "success")

        if local_windows:
            if cnb_done and (not cnb_ok or rel_published):
                if not cnb_ok:
                    info(f"CNB 构建失败，日志页面: {cnb_state['url']}")
                    info("排查 OpenWrt 日志: git fetch cnb ci/logs --force; git show FETCH_HEAD:openwrt-build.log")
                    return False
                if gh_state and gh_done and not gh_ok:
                    info(f"[提示] GitHub Actions 失败 ({gh_state['url']})，但本地 Windows 已完成发布。")
                return True
        else:
            if cnb_done and gh_done:
                if not cnb_ok:
                    info(f"CNB 构建失败，日志页面: {cnb_state['url']}")
                    info("排查 OpenWrt 日志: git fetch cnb ci/logs --force; git show FETCH_HEAD:openwrt-build.log")
                if not gh_ok:
                    info(f"GitHub Actions 失败，详情: {gh_state['url']}")
                return cnb_ok and gh_ok
            if cnb_done and not cnb_ok:
                info(f"CNB 构建失败，日志页面: {cnb_state['url']}")
                info("排查 OpenWrt 日志: git fetch cnb ci/logs --force; git show FETCH_HEAD:openwrt-build.log")
                return False

        if time.time() >= deadline:
            info("[错误] 等待 CI 构建超时")
            if cnb_state:
                info(f"  CNB: {cnb_state['url']}")
            if gh_state:
                info(f"  GH : {gh_state['url']}")
            return False

        time.sleep(poll_sec)


def upload_github_release_assets(gh_slug, tag, notes, files, token):
    if not token:
        die("缺少 GitHub token，无法上传本地 Windows 产物到 GitHub Release")
    st, rel = gh_json("GET", f"/repos/{gh_slug}/releases/tags/{tag}", token)
    if st == 404:
        st, rel = gh_json(
            "POST",
            f"/repos/{gh_slug}/releases",
            token,
            data={
                "tag_name": tag,
                "name": tag,
                "body": notes,
                "draft": False,
                "prerelease": False,
                "generate_release_notes": True,
            },
        )
        if st not in (200, 201) or not isinstance(rel, dict):
            die(f"创建 GitHub Release 失败 (HTTP {st}): {rel}")
        info(f"已创建 GitHub Release {tag}")
    elif st != 200 or not isinstance(rel, dict):
        die(f"查询 GitHub Release 失败 (HTTP {st}): {rel}")
    else:
        info(f"复用 GitHub Release {tag} (id {rel.get('id')})")

    existing_assets = {a.get("name"): a.get("id") for a in (rel.get("assets") or [])}
    upload_base = (rel.get("upload_url") or "").split("{", 1)[0]
    if not upload_base:
        die(f"GitHub Release 未返回 upload_url: {rel}")

    for path in files:
        name = path.name
        if name in existing_assets:
            del_st, _ = gh_json("DELETE", f"/repos/{gh_slug}/releases/assets/{existing_assets[name]}", token)
            if del_st not in (200, 204, 404):
                die(f"删除旧 GitHub 资产 {name} 失败 (HTTP {del_st})")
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


def build_sign_upload_local_windows(tag, version, notes, platforms, cnb_slug, gh_slug, cnb_token, gh_token):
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

    with tempfile.NamedTemporaryFile("w", encoding="utf-8", suffix=".md", delete=False) as tf:
        tf.write(notes)
        notes_file = tf.name
    try:
        env = dict(os.environ)
        env["CNB_API_TOKEN"] = cnb_token
        env["CNB_REPO_SLUG"] = cnb_slug
        run_cmd(
            [
                sys.executable,
                str(REPO_ROOT / "packaging" / "cnb-release.py"),
                "--tag",
                tag,
                "--dir",
                str(dist_ver),
                "--expect",
                ",".join(platforms),
                "--body-file",
                notes_file,
            ],
            env=env,
            capture=False,
        )
    finally:
        try:
            os.unlink(notes_file)
        except OSError:
            pass

    win_files = [
        dist_ver / "wushang-agent-windows-amd64.zip",
        dist_ver / "wushang-agent-windows-amd64.bin",
        dist_ver / "wushang-agent-windows-amd64.manifest",
        dist_ver / "SHA256SUMS",
    ]
    upload_github_release_assets(gh_slug, tag, notes, win_files, gh_token)


def verify_release(tag_input, cnb_slug, gh_slug, cnb_token, gh_token):
    tag, version = normalize_tag(tag_input)
    platforms = read_platforms()
    openssl = find_openssl()
    if not openssl:
        die("未找到 openssl，无法验证 Ed25519 签名")
    update_slug = extract_update_base_slug()
    pubkey_pem = extract_update_pubkey_pem()

    info(f"\n=== 端到端验证 {tag} ===")
    errors = []
    warnings = []

    # 1. CNB Release
    cnb_st, cnb_rel = cnb_json("GET", f"/{cnb_slug}/-/releases/tags/{tag}", cnb_token)
    cnb_is_latest = False
    if cnb_st != 200 or not isinstance(cnb_rel, dict):
        errors.append(f"CNB Release {tag} 查询失败: HTTP {cnb_st}")
        cnb_assets = set()
    else:
        draft = bool(cnb_rel.get("draft"))
        cnb_is_latest = bool(cnb_rel.get("is_latest"))
        cnb_assets = {a.get("name") for a in (cnb_rel.get("assets") or [])}
        info(f"[OK] CNB Release: draft={draft}, is_latest={cnb_is_latest}, assets={len(cnb_assets)}")
        if draft:
            errors.append("CNB Release 仍为草稿 (draft=True)")
        if not cnb_is_latest:
            warnings.append(f"CNB Release {tag} 当前不是 latest（可能已有更新版本）")
        expected_files = {"SHA256SUMS"}
        for plat in platforms:
            ext = ARCHIVE_EXT.get(plat, "tar.gz")
            expected_files.update({
                f"wushang-agent-{plat}.{ext}",
                f"wushang-agent-{plat}.bin",
                f"wushang-agent-{plat}.manifest",
            })
        missing = sorted(expected_files - cnb_assets)
        if missing:
            errors.append(f"CNB Release 缺少资产: {', '.join(missing)}")
        else:
            info(f"[OK] CNB Release 预期资产齐全 ({len(expected_files)} 项)")

    # 2. GitHub Release
    gh_st, gh_rel = gh_json("GET", f"/repos/{gh_slug}/releases/tags/{tag}", gh_token)
    if gh_st != 200 or not isinstance(gh_rel, dict):
        errors.append(f"GitHub Release {tag} 查询失败: HTTP {gh_st}")
    else:
        gh_draft = bool(gh_rel.get("draft"))
        gh_assets = {a.get("name") for a in (gh_rel.get("assets") or [])}
        gh_expected = {
            "wushang-agent-windows-amd64.zip",
            "wushang-agent-windows-amd64.bin",
            "wushang-agent-windows-amd64.manifest",
            "SHA256SUMS",
        }
        gh_missing = sorted(gh_expected - gh_assets)
        if gh_draft:
            errors.append("GitHub Release 仍为草稿 (draft=True)")
        if gh_missing:
            errors.append(f"GitHub Release 缺少资产: {', '.join(gh_missing)}")
        else:
            info(f"[OK] GitHub Release: draft={gh_draft}, Windows 资产齐全 ({len(gh_assets)} 项)")

    # 3. SHA256SUMS
    sums_url = f"{CNB_WEB}/{cnb_slug}/-/releases/download/{tag}/SHA256SUMS"
    s_code, s_bytes = http_request("GET", sums_url, headers={"Accept": "*/*"}, timeout=60)
    sums_map = {}
    if s_code != 200:
        errors.append(f"下载 CNB SHA256SUMS 失败: HTTP {s_code} ({sums_url})")
    else:
        for line in s_bytes.decode("utf-8", "replace").splitlines():
            parts = line.split()
            if len(parts) == 2:
                sums_map[parts[1]] = parts[0]
        expected_sum_entries = set()
        for plat in platforms:
            ext = ARCHIVE_EXT.get(plat, "tar.gz")
            expected_sum_entries.update({
                f"wushang-agent-{plat}.{ext}",
                f"wushang-agent-{plat}.bin",
                f"wushang-agent-{plat}.manifest",
            })
        missing_sums = sorted(expected_sum_entries - set(sums_map.keys()))
        if missing_sums:
            errors.append(f"SHA256SUMS 缺少条目: {', '.join(missing_sums)}")
        else:
            info(f"[OK] SHA256SUMS 包含全部 {len(expected_sum_entries)} 个校验条目")

    # 4. Ed25519 manifest 验签 + latest/download 检查
    with tempfile.TemporaryDirectory(prefix="wushang-verify-") as tmpdir:
        tmp = Path(tmpdir)
        pub_file = tmp / "pub.pem"
        pub_file.write_text(pubkey_pem, encoding="ascii")

        for plat in platforms:
            m_name = f"wushang-agent-{plat}.manifest"
            m_url = f"{CNB_WEB}/{cnb_slug}/-/releases/download/{tag}/{m_name}"
            m_code, m_bytes = http_request("GET", m_url, headers={"Accept": "*/*"}, timeout=60)
            if m_code != 200:
                errors.append(f"下载 {m_name} 失败: HTTP {m_code}")
                continue
            if len(m_bytes) <= 64:
                errors.append(f"{m_name} 长度异常 ({len(m_bytes)} bytes)")
                continue
            sig, meta = m_bytes[:64], m_bytes[64:]
            try:
                meta_text = meta.decode("ascii")
            except UnicodeDecodeError:
                errors.append(f"{m_name} metadata 非 ASCII")
                continue

            parts = meta_text.strip().split()
            if len(parts) != 5 or parts[0] != "wushang-v1" or parts[1] != plat or parts[2] != version:
                errors.append(f"{m_name} metadata 不匹配: {meta_text.strip()!r}")
                continue
            meta_size, meta_sha = parts[3], parts[4]
            bin_name = f"wushang-agent-{plat}.bin"
            if sums_map and sums_map.get(bin_name) != meta_sha:
                errors.append(f"{m_name} 的 sha256 ({meta_sha}) 与 SHA256SUMS 中 {bin_name} ({sums_map.get(bin_name)}) 不一致")
                continue

            sig_file = tmp / f"{plat}.sig"
            meta_file = tmp / f"{plat}.meta"
            sig_file.write_bytes(sig)
            meta_file.write_bytes(meta)
            v_res = run_cmd(
                [openssl, "pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", str(pub_file),
                 "-in", str(meta_file), "-sigfile", str(sig_file)],
                check=False,
            )
            if v_res.returncode != 0:
                errors.append(f"{m_name} Ed25519 验签失败: {(v_res.stderr or v_res.stdout).strip()}")
                continue

            latest_note = ""
            if cnb_is_latest:
                l_url = f"{CNB_WEB}/{update_slug}/-/releases/latest/download/{m_name}"
                l_code, l_bytes = http_request("GET", l_url, headers={"Accept": "*/*"}, timeout=60)
                if l_code != 200:
                    errors.append(f"latest/download/{m_name} 返回 HTTP {l_code}")
                    continue
                if l_bytes != m_bytes:
                    errors.append(f"latest/download/{m_name} 内容与 {tag} 不一致")
                    continue
                latest_note = "，latest/download 200 且字节一致"

            info(f"[OK] {plat}: Ed25519 验签通过 (size={meta_size}, manifest={len(m_bytes)}B{latest_note})")

    info(f"\nCNB Release   : {CNB_WEB}/{cnb_slug}/-/releases/tag/{tag}")
    info(f"GitHub Release: https://github.com/{gh_slug}/releases/tag/{tag}")
    for w in warnings:
        info(f"[提示] {w}")
    if errors:
        info("\n验证未通过:")
        for e in errors:
            info(f"  - {e}")
        return False
    info(f"\n[完成] {tag} 全部验证通过！")
    return True


def parse_args(argv):
    parser = argparse.ArgumentParser(
        description="Wushang Agent 一键发布工具（CNB 构建 Linux+OpenWrt，GitHub Actions 构建 Windows）"
    )
    parser.add_argument("version", nargs="?", help="目标版本：X.Y.Z / patch / minor / major / current")
    parser.add_argument("-y", "--yes", action="store_true", help="跳过交互确认直接发布")
    parser.add_argument("--dry-run", action="store_true", help="仅执行预检并展示计划，不做任何修改或推送")
    parser.add_argument("--local-windows", action="store_true", help="本地构建并签名 Windows 包并直接上传，加速发布")
    parser.add_argument("--no-wait", action="store_true", help="推送 tag 后立即退出，不等待 CI 完成")
    parser.add_argument("--watch", metavar="TAG", help="接管并监控已推送 tag 的 CI 与 Release 状态")
    parser.add_argument("--verify", metavar="TAG", help="仅对指定已有 Release 做端到端验收与验签")
    parser.add_argument("--notes", help="自定义 Release 说明文本")
    parser.add_argument("--notes-file", help="从文件读取自定义 Release 说明")
    parser.add_argument("--allow-dirty", action="store_true", help="允许存在未提交的已跟踪修改（仍只提交 CMakeLists.txt）")
    parser.add_argument("--allow-branch", action="store_true", help="允许在非 main 分支执行发布")
    parser.add_argument("--timeout", type=int, default=45, help="等待 CI 超时分钟数（默认 45）")
    parser.add_argument("--poll", type=int, default=15, help="轮询间隔秒数（默认 15）")
    parser.add_argument("--cnb-remote", default="cnb", help="CNB git remote 名称（默认 cnb）")
    parser.add_argument("--gh-remote", default="origin", help="GitHub git remote 名称（默认 origin）")
    return parser.parse_args(argv)


def main(argv=None):
    configure_stdio()
    args = parse_args(argv if argv is not None else sys.argv[1:])

    cnb_slug = get_remote_slug(args.cnb_remote)
    gh_slug = get_remote_slug(args.gh_remote)
    cnb_token = get_cnb_token()
    gh_token = get_gh_token()

    if args.verify:
        if not cnb_token:
            die("缺少 CNB token（请设置 CNB_API_TOKEN/CNB_TOKEN 或配置 git credential）")
        ok = verify_release(args.verify, cnb_slug, gh_slug, cnb_token, gh_token)
        return 0 if ok else 1

    if args.watch:
        if not cnb_token:
            die("缺少 CNB token（请设置 CNB_API_TOKEN/CNB_TOKEN 或配置 git credential）")
        tag, version = normalize_tag(args.watch)
        sha_res = run_git("rev-list", "-n", "1", tag, check=False)
        target_sha = sha_res.stdout.strip() if sha_res.returncode == 0 else None
        if args.local_windows:
            head_sha = run_git("rev-parse", "HEAD").stdout.strip()
            if not target_sha or head_sha != target_sha:
                die(f"当前 HEAD ({head_sha[:7]}) 与 {tag} ({(target_sha or '缺失')[:7]}) 不一致，拒绝本地构建")
            cmake_ver = read_cmake_version()
            if cmake_ver != version:
                die(f"当前 CMakeLists.txt 版本 ({cmake_ver}) 与 {tag} 不一致，拒绝本地构建")
            if not gh_token:
                die("--local-windows 需要 GitHub token 才能上传 Windows 产物到 GitHub Release")
            win_required = {
                "wushang-agent-windows-amd64.zip",
                "wushang-agent-windows-amd64.bin",
                "wushang-agent-windows-amd64.manifest",
            }
            cnb_st, cnb_rel = cnb_json("GET", f"/{cnb_slug}/-/releases/tags/{tag}", cnb_token)
            cnb_assets = {a.get("name") for a in (cnb_rel.get("assets") or [])} if (cnb_st == 200 and isinstance(cnb_rel, dict)) else set()
            gh_st, gh_rel = gh_json("GET", f"/repos/{gh_slug}/releases/tags/{tag}", gh_token)
            gh_assets = {a.get("name") for a in (gh_rel.get("assets") or [])} if (gh_st == 200 and isinstance(gh_rel, dict)) else set()
            if not (win_required <= cnb_assets and (win_required | {"SHA256SUMS"}) <= gh_assets):
                if args.notes_file:
                    notes = Path(args.notes_file).read_text(encoding="utf-8").strip()
                elif args.notes is not None:
                    notes = args.notes.strip()
                else:
                    tag_body_res = run_git("tag", "-l", "--format=%(contents)", tag, check=False)
                    tag_body = tag_body_res.stdout.strip() if tag_body_res.returncode == 0 else ""
                    if tag_body and tag_body not in {tag, version, f"Wushang Agent {tag}"}:
                        notes = tag_body
                    else:
                        notes = generate_notes(version, ref=tag)
                if not notes:
                    notes = f"Wushang Agent {tag}"
                info(f"Release 说明:\n" + "\n".join("  " + ln for ln in notes.splitlines()))
                build_sign_upload_local_windows(
                    tag, version, notes, read_platforms(), cnb_slug, gh_slug, cnb_token, gh_token
                )
            else:
                info(f"[OK] {tag} 的 windows-amd64 资产在 CNB 与 GitHub 上已齐全，跳过本地构建")
        ok = watch_release(
            tag, cnb_slug, gh_slug, cnb_token, gh_token,
            target_sha=target_sha, timeout_min=args.timeout, poll_sec=args.poll,
            local_windows=args.local_windows,
        )
        if not ok:
            return 1
        return 0 if verify_release(tag, cnb_slug, gh_slug, cnb_token, gh_token) else 1

    # --- 标准发布流程 ---
    info("=== 预检 ===")
    info(f"CNB remote   : {args.cnb_remote} ({cnb_slug})")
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
        info(f"[提示] 忽略 {len(tracked)} 个已跟踪未提交修改（发布提交仅包含 CMakeLists.txt）")
    else:
        info("[OK] 已跟踪文件无未提交修改")
    if untracked:
        info(f"[提示] 检测到 {len(untracked)} 个未跟踪文件（不会被提交）")

    info("正在同步远端引用 (fetch)...")
    run_git("fetch", "--tags", args.gh_remote)
    run_git("fetch", "--tags", args.cnb_remote)
    run_git("fetch", args.gh_remote, branch)
    run_git("fetch", args.cnb_remote, branch)

    for remote in (args.cnb_remote, args.gh_remote):
        cnt = run_git("rev-list", "--left-right", "--count", f"HEAD...{remote}/{branch}", check=False)
        if cnt.returncode == 0 and cnt.stdout.strip():
            parts = cnt.stdout.strip().split()
            if len(parts) == 2:
                ahead, behind = int(parts[0]), int(parts[1])
                if behind > 0:
                    die(f"本地 HEAD 落后 {remote}/{branch} 共 {behind} 个提交，请先 pull/rebase")
                info(f"[OK] 与 {remote}/{branch} 关系: 领先 {ahead}, 落后 0")

    cmake_ver = read_cmake_version()
    if args.version:
        target_ver = bump_semver(cmake_ver, args.version)
        reason = f"来自参数 {args.version!r}"
    else:
        suggested, reason = suggest_version(cmake_ver)
        if args.yes or args.dry_run:
            target_ver = suggested
        else:
            raw = input(f"请输入发布版本号（默认 {suggested}，{reason}）: ").strip()
            target_ver = bump_semver(cmake_ver, raw) if raw else suggested
    target_tag = f"v{target_ver}"
    info(f"[OK] 当前工程版本: {cmake_ver} -> 目标发布: {target_tag}（{reason}）")

    if tag_exists_local(target_tag):
        die(f"本地已存在 tag {target_tag}")
    if tag_exists_remote(args.cnb_remote, target_tag):
        die(f"CNB 远端已存在 tag {target_tag}")
    if tag_exists_remote(args.gh_remote, target_tag):
        die(f"GitHub 远端已存在 tag {target_tag}")
    info(f"[OK] {target_tag} 在本地与双端均未被占用")

    if not cnb_token:
        die("缺少 CNB token（请设置 CNB_API_TOKEN/CNB_TOKEN 或配置 git credential）")
    info(f"[OK] CNB token 已就绪（长度 {len(cnb_token)}）")

    if gh_token:
        info(f"[OK] GitHub token 已就绪（长度 {len(gh_token)}）")
    elif args.local_windows:
        die("--local-windows 需要 GitHub token 才能上传 Windows 产物到 GitHub Release")
    elif not args.no_wait:
        info("[提示] 未检测到 GitHub token，监控公开仓库时可能受匿名 API 速率限制")

    if args.local_windows:
        if not find_openssl():
            die("--local-windows 需要本地 openssl")
        if not (REPO_ROOT / ".signature" / "update-ed25519.pem").is_file():
            die("--local-windows 需要本地私钥 .signature/update-ed25519.pem")
        info("[OK] 本地 Windows 构建与签名环境就绪")

    if args.notes_file:
        notes = Path(args.notes_file).read_text(encoding="utf-8").strip()
    elif args.notes is not None:
        notes = args.notes.strip()
    else:
        notes = generate_notes(target_ver)
    if not notes:
        notes = f"Wushang Agent {target_tag}"

    platforms = read_platforms()
    need_bump = cmake_ver != target_ver
    info("\n=== 发布计划 ===")
    info(f"目标版本  : {target_tag} (platforms: {', '.join(platforms)})")
    info(f"更新版本  : {'是 (' + cmake_ver + ' -> ' + target_ver + ', 仅提交 CMakeLists.txt)' if need_bump else '否 (已匹配)'}")
    info(f"推送远端  : {args.cnb_remote} + {args.gh_remote} ({branch} + {target_tag})")
    info(f"本地 Win  : {'构建+签名+上传' if args.local_windows else '交给 GitHub Actions'}")
    info(f"等待验证  : {'否 (--no-wait)' if args.no_wait else f'是 (超时 {args.timeout}m)'}")
    info("Release 说明预览:\n" + "\n".join("  " + ln for ln in notes.splitlines()))

    if args.dry_run:
        info("\n[dry-run] 预检通过，未做任何修改或推送。")
        return 0

    if not args.yes:
        ans = input(f"\n确认发布 {target_tag}？[y/N]: ").strip().lower()
        if ans not in ("y", "yes"):
            info("已取消发布。")
            return 0

    # --- 执行发布 ---
    if need_bump:
        info(f"\n正在更新 CMakeLists.txt -> {target_ver} 并提交...")
        write_cmake_version(target_ver)
        run_git("commit", "--only", "--", "CMakeLists.txt", "-m", f"chore(release): {target_tag}")

    with tempfile.NamedTemporaryFile("w", encoding="utf-8", suffix=".md", delete=False) as tf:
        tf.write(notes + "\n")
        tag_msg_file = tf.name
    try:
        run_git("tag", "-a", target_tag, "-F", tag_msg_file)
    finally:
        try:
            os.unlink(tag_msg_file)
        except OSError:
            pass

    target_sha = run_git("rev-parse", "HEAD").stdout.strip()
    info(f"已创建附注 tag {target_tag} -> {target_sha[:7]}")

    for remote in (args.cnb_remote, args.gh_remote):
        info(f"正在推送 {branch} 到 {remote}...")
        run_git("push", remote, branch, capture=False)
    for remote in (args.cnb_remote, args.gh_remote):
        info(f"正在推送 {target_tag} 到 {remote}...")
        run_git("push", remote, f"refs/tags/{target_tag}", capture=False)

    if args.local_windows:
        build_sign_upload_local_windows(
            target_tag, target_ver, notes, platforms, cnb_slug, gh_slug, cnb_token, gh_token
        )

    if args.no_wait:
        info(f"\n已推送 {target_tag}。后续可用以下命令监控和验证：")
        info(f"  .\\release.ps1 -Watch {target_tag}")
        return 0

    ok = watch_release(
        target_tag, cnb_slug, gh_slug, cnb_token, gh_token,
        target_sha=target_sha, timeout_min=args.timeout, poll_sec=args.poll,
        local_windows=args.local_windows,
    )
    if not ok:
        return 1
    return 0 if verify_release(target_tag, cnb_slug, gh_slug, cnb_token, gh_token) else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\n已中断。", file=sys.stderr)
        sys.exit(130)
