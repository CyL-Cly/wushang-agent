"""Release identifiers shared by the build, publisher and verifier."""
import json
from pathlib import Path
import re
import sys

VERSIONS = Path(__file__).with_name("versions.json")
PLATFORMS = ("windows-amd64", "linux-amd64", "openwrt-25.12-arm64")
ALIASES = {p.split("-")[0]: p for p in PLATFORMS}
SEMVER_RE = re.compile(r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$")
LAST_SHARED = "2.2.6"


def version_key(version):
    if not SEMVER_RE.fullmatch(version):
        raise ValueError(f"Invalid version: {version!r}")
    return tuple(map(int, version.split(".")))


def versions(path=VERSIONS):
    data = json.loads(path.read_bytes())
    if set(data) != set(PLATFORMS):
        raise ValueError(f"Invalid platform list in {path}")
    for value in data.values():
        version_key(value)
    return data


def release_tag(platform, version):
    version_key(version)
    if platform not in PLATFORMS:
        raise ValueError(f"Invalid platform: {platform}")
    return platform.split("-")[0] + "-v" + version


def parse_tag(tag):
    prefix, sep, version = tag.partition("-v")
    if sep and prefix in ALIASES:
        version_key(version)
        return ALIASES[prefix], version
    if tag.startswith("v") and version_key(tag[1:]) <= version_key(LAST_SHARED):
        return None, tag[1:]
    raise ValueError(f"Expected a platform tag, got {tag!r}")


if __name__ == "__main__":
    print(versions()[sys.argv[1]])
