#!/usr/bin/env python3
"""Generate a CycloneDX SBOM and a build provenance record for a release package.

Both files are written into the release asset directory and their digests are
appended to that directory's SHA256SUMS, so `cnb-release.py` / `release.py`
can refuse to publish a package that cannot prove what it was built from.

Usage:
    python3 packaging/sbom.py --platform linux-amd64 --version 2.3.4 --dir dist/v2.3.4

Only the standard library is used: this runs on the CNB build containers and on
the Windows release runner without extra packages.
"""
import argparse
import datetime
import hashlib
import json
import os
import subprocess
import sys
import uuid
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent

ARCHIVE_EXT = {"windows-amd64": "zip"}
STEM = "wushang-agent-"

# Native libraries the portable Linux package links or embeds. Versions are
# filled in from dpkg when available, otherwise reported as "unknown".
LINUX_NATIVE = [
    "libprotobuf-dev", "libwebsockets-dev", "libtomlplusplus-dev", "libsqlite3-dev",
    "libargon2-dev", "libcurl4-openssl-dev", "libssl-dev", "zlib1g-dev", "libcap-dev",
    "libsystemd-dev",
]
OPENWRT_NATIVE = ["libopenssl", "libcurl", "libsqlite3", "libargon2", "zlib", "libubox", "libblobmsg-json"]


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def read_json(path):
    try:
        with open(path, encoding="utf-8") as handle:
            return json.load(handle)
    except (OSError, ValueError):
        return None


def component(name, version, purl_type, **extra):
    entry = {"type": "library", "name": name, "version": version}
    purl = f"pkg:{purl_type}/{name}@{version}" if version and version != "unknown" else f"pkg:{purl_type}/{name}"
    entry["purl"] = purl
    entry.update(extra)
    return entry


def npm_components(lock_path):
    """Every resolved package in panel-web/package-lock.json (production and dev)."""
    lock = read_json(lock_path)
    if not isinstance(lock, dict):
        return []
    out = []
    for key, meta in sorted((lock.get("packages") or {}).items()):
        if not key or not isinstance(meta, dict):
            continue  # the "" entry is the project itself
        name = meta.get("name") or key.split("node_modules/")[-1]
        version = meta.get("version") or "unknown"
        entry = component(name, version, "npm")
        integrity = meta.get("integrity")
        if isinstance(integrity, str) and integrity.startswith("sha512-"):
            entry["hashes"] = [{"alg": "SHA-512", "content": integrity.split("-", 1)[1]}]
        if meta.get("dev"):
            entry["scope"] = "optional"
        out.append(entry)
    return out


def vcpkg_components(vcpkg_path):
    data = read_json(vcpkg_path)
    if not isinstance(data, dict):
        return []
    out = []
    for dep in data.get("dependencies") or []:
        if isinstance(dep, str):
            out.append(component(dep, "unknown", "generic"))
        elif isinstance(dep, dict) and dep.get("name"):
            out.append(component(dep["name"], str(dep.get("version", "unknown")), "generic"))
    return out


def dpkg_versions(names):
    try:
        raw = subprocess.check_output(
            ["dpkg-query", "-W", "-f", "${Package} ${Version}\n", *names],
            stderr=subprocess.DEVNULL, text=True)
    except (OSError, subprocess.CalledProcessError):
        return {}
    versions = {}
    for line in raw.splitlines():
        parts = line.split()
        if len(parts) == 2:
            versions[parts[0]] = parts[1]
    return versions


def native_components(platform):
    if platform == "windows-amd64":
        return vcpkg_components(REPO / "vcpkg.json")
    names = OPENWRT_NATIVE if platform.startswith("openwrt") else LINUX_NATIVE
    versions = dpkg_versions(names) if not platform.startswith("openwrt") else {}
    return [component(name, versions.get(name, "unknown"), "deb") for name in names]


def artifact_components(directory, platform):
    out = []
    stem = STEM + platform
    archive = stem + "." + ARCHIVE_EXT.get(platform, "tar.gz")
    for name in (archive, stem + ".bin"):
        path = directory / name
        if path.is_file():
            out.append({
                "type": "application",
                "name": name,
                "version": "unknown",
                "hashes": [{"alg": "SHA-256", "content": sha256_file(path)}],
            })
    return out


def builder_id():
    for env, template in (
        ("GITHUB_WORKFLOW_REF", "https://github.com/{0}"),
        ("CNB_REPO_SLUG", "https://cnb.cool/{0}"),
    ):
        value = os.environ.get(env)
        if value:
            return template.format(value)
    return "https://cnb.cool/runner_action/wushang-agent"


def build_invocation():
    for env in ("GITHUB_RUN_ID", "CNB_BUILD_ID", "CNB_PIPELINE_ID"):
        value = os.environ.get(env)
        if value:
            return value
    return "unknown"


def git_commit():
    try:
        return subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=REPO, text=True).strip()
    except (OSError, subprocess.CalledProcessError):
        return "unknown"


def update_sums(directory, names):
    sums = directory / "SHA256SUMS"
    lines = []
    if sums.is_file():
        lines = [line for line in sums.read_text(encoding="ascii").splitlines() if line.strip()]
    kept = [line for line in lines if line.split()[-1] not in names]
    for name in names:
        kept.append(f"{sha256_file(directory / name)}  {name}")
    sums.write_text("".join(line + "\n" for line in kept), encoding="ascii")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--platform", required=True, choices=sorted(set(list(ARCHIVE_EXT) + ["linux-amd64", "openwrt-25.12-arm64"])))
    parser.add_argument("--version", required=True)
    parser.add_argument("--dir", required=True, help="release asset directory, e.g. dist/v2.3.4")
    parser.add_argument("--tag", help="release tag, defaults to <platform-prefix>-v<version>")
    parser.add_argument("--image", default=os.environ.get("WUSHANG_BUILD_IMAGE", "unknown"),
                        help="build container image reference (ideally pinned by digest)")
    args = parser.parse_args()

    directory = Path(args.dir)
    if not directory.is_dir():
        raise SystemExit(f"missing directory: {directory}")
    stem = STEM + args.platform
    archive = stem + "." + ARCHIVE_EXT.get(args.platform, "tar.gz")
    if not (directory / archive).is_file():
        raise SystemExit(f"missing package: {directory / archive}")
    if not (directory / (stem + ".bin")).is_file():
        raise SystemExit(f"missing executable: {directory / (stem + '.bin')} (run sign-release first)")

    now = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    tag = args.tag or f"{args.platform.split('-')[0]}-v{args.version}"
    commit = git_commit()
    components = artifact_components(directory, args.platform)
    components += native_components(args.platform)
    components += npm_components(REPO / "panel-web" / "package-lock.json")

    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": now,
            "tools": {"components": [{"type": "application", "name": "packaging/sbom.py", "version": "1"}]},
            "component": {
                "type": "application",
                "name": "wushang-agent",
                "version": args.version,
                "purl": f"pkg:generic/wushang-agent@{args.version}?platform={args.platform}",
            },
            "properties": [
                {"name": "wushang:platform", "value": args.platform},
                {"name": "wushang:tag", "value": tag},
                {"name": "wushang:commit", "value": commit},
            ],
        },
        "components": components,
    }

    subjects = []
    for name in (archive, stem + ".bin", stem + ".manifest", stem + ".archive.manifest"):
        path = directory / name
        if path.is_file():
            subjects.append({"name": name, "digest": {"sha256": sha256_file(path)}})

    provenance = {
        "schema": "https://wushang.local/schemas/provenance/v1",
        "generatedAt": now,
        "subjects": subjects,
        "build": {
            "platform": args.platform,
            "version": args.version,
            "tag": tag,
            "commit": commit,
            "builder": builder_id(),
            "invocation": build_invocation(),
            "image": args.image,
            "host": os.environ.get("RUNNER_OS") or os.environ.get("CNB_OS") or "unknown",
        },
    }

    sbom_name = stem + ".sbom.json"
    prov_name = stem + ".provenance.json"
    (directory / sbom_name).write_text(json.dumps(sbom, indent=2, sort_keys=False) + "\n", encoding="utf-8")
    (directory / prov_name).write_text(json.dumps(provenance, indent=2, sort_keys=False) + "\n", encoding="utf-8")
    update_sums(directory, (sbom_name, prov_name))
    print(f"wrote {sbom_name} ({len(components)} components) and {prov_name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
