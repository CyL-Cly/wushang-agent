"""Offline regression tests for platform releases. No credentials or network."""
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import sys
import subprocess
import urllib.error
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest.mock import patch, Mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packaging"))
import release
from platform_versions import PLATFORMS, parse_tag, release_tag, LAST_SHARED

spec = importlib.util.spec_from_file_location("publisher", ROOT / "packaging/cnb-release.py")
publisher = importlib.util.module_from_spec(spec)
spec.loader.exec_module(publisher)
WIN, LINUX, WRT = PLATFORMS


def fixture(platform, version, signer, modern=True):
    archive, binary, manifest = publisher.files_for(platform)
    data = (platform + version).encode()
    digest = hashlib.sha256(data).hexdigest()
    meta = f"wushang-v1 {platform} {version} {len(data)} {digest}\n".encode()
    result = {binary: data, archive: b"package" + data, manifest: signer(meta) + meta}
    if modern:
        blob = result[archive]
        meta = f"wushang-archive-v1 {platform} {version} {len(blob)} {hashlib.sha256(blob).hexdigest()}\n".encode()
        result[publisher.archive_manifest_for(platform)] = signer(meta) + meta
        for name in publisher.attestation_for(platform):
            result[name] = b'{"test":true}\n'
    result["SHA256SUMS"] = "".join(f"{hashlib.sha256(v).hexdigest()}  {k}\n" for k, v in result.items()).encode()
    return result


class Planning(unittest.TestCase):
    def test_windows_build_policy_is_always_local(self):
        self.assertTrue(release.windows_local_policy(WIN))
        self.assertTrue(release.windows_local_policy(WIN, existing=True))
        self.assertTrue(release.windows_local_policy(None))
        self.assertFalse(release.windows_local_policy(LINUX))
        self.assertFalse(release.windows_local_policy(WRT))
        self.assertFalse((ROOT / ".github/workflows/release.yml").exists())
        for name in ("test.yml",):
            text = (ROOT / ".github/workflows" / name).read_text(encoding="utf-8")
            self.assertNotRegex(text, r"runs-on:\s*windows-")

    def test_increment(self):
        current = {WIN: "2.3.4", LINUX: "3.2.9", WRT: "2.2.6"}
        with patch.object(release, "previous_semver_tag", side_effect=lambda p: release_tag(p, current[p])):
            self.assertEqual(release.plan_versions(current, [LINUX], "patch"), {LINUX: "3.2.10"})
            self.assertEqual(release.plan_versions(current, PLATFORMS, None),
                             {WIN: "2.3.5", LINUX: "3.2.10", WRT: "2.2.7"})
            with self.assertRaises(SystemExit), redirect_stderr(io.StringIO()):
                release.plan_versions(current, [WIN], "2.2.7")

    def test_independent_history(self):
        tags = "windows-v4.0.0\nv2.2.6\nv4.0.0\nstable\nlinux-v2.2.9\nlinux-v2.2.10\n"
        with patch.object(release, "run_git", return_value=Mock(stdout=tags)):
            self.assertEqual(release.previous_semver_tag(LINUX), "linux-v2.2.10")
            self.assertEqual(release.previous_semver_tag(WRT), "v2.2.6")
        self.assertEqual(parse_tag("v2.2.6"), (None, "2.2.6"))
        with self.assertRaises(ValueError):
            parse_tag("v2.2.7")
        with self.assertRaises(ValueError):
            parse_tag("linux-v2.03.7")
        for p in PLATFORMS:
            self.assertEqual(parse_tag(release_tag(p, "2.3.0")), (p, "2.3.0"))

    def test_cli_only_commits_and_tags_one_platform(self):
        current = {WIN: "4.0.0", LINUX: "2.2.9", WRT: "2.2.6"}
        def git(*args, **kwargs):
            output = {"branch": "main", "rev-parse": "12345678", "rev-list": "0 0"}.get(args[0], "")
            return Mock(stdout=output, returncode=0)
        with tempfile.TemporaryDirectory() as tmp, \
                patch.object(release, "VERSIONS", Path(tmp) / "versions.json"), \
                patch.object(release, "versions", return_value=current), \
                patch.object(release, "get_remote_slug", return_value="repo"), \
                patch.object(release, "get_cnb_token", return_value="fake"), \
                patch.object(release, "get_gh_token", side_effect=AssertionError), \
                patch.object(release, "tag_exists_local", return_value=False), \
                patch.object(release, "tag_exists_remote", return_value=False), \
                patch.object(release, "run_git", side_effect=git) as commands, \
                patch.object(release, "run_cmd") as tag, redirect_stdout(io.StringIO()):
            result = release.main(["patch", "--platform", "Linux", "--yes", "--no-wait"])
            self.assertEqual(result, 0)
            self.assertEqual(json.loads(release.VERSIONS.read_bytes()), {**current, LINUX: "2.2.10"})
            tag.assert_called_once()
            self.assertEqual(tag.call_args.args[0][3], "linux-v2.2.10")
            pushes = [c.args[2] for c in commands.call_args_list if c.args[0] == "push"]
            self.assertEqual(pushes, ["main", "main", "refs/tags/linux-v2.2.10", "refs/tags/linux-v2.2.10"])

    def test_only_wait_for_requested_job(self):
        for platform in PLATFORMS:
            with patch.object(release, "fetch_cnb_build_state", return_value=(
                    dict(sn=1, status="success", duration=1, pipelines=[]), "")) as cnb, \
                 patch.object(release, "fetch_gh_run_state", return_value=(
                    dict(status="completed", conclusion="success", step="", run_number=1), "")) as gh, \
                 patch.object(release, "cnb_json", return_value=(200, {"draft": False, "is_latest": False})), \
                 redirect_stdout(io.StringIO()):
                self.assertTrue(release.watch_release(release_tag(platform, "2.2.7"), "", "", "", "", timeout_min=0))
                self.assertEqual(cnb.called, platform != WIN)
                self.assertEqual(gh.called, platform == WIN)


class Publishing(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.key_dir = Path(directory.name)
        self.openssl = release.find_openssl()
        self.assertTrue(self.openssl, "OpenSSL is required for real signature tests")
        self.key = self.key_dir / "test-key.pem"
        subprocess.run([self.openssl, "genpkey", "-algorithm", "ED25519", "-out", str(self.key)], check=True, capture_output=True)
        public = subprocess.check_output([self.openssl, "pkey", "-in", str(self.key), "-pubout"], text=True)
        for mock in (patch.object(publisher, "pinned_public_key", return_value=public),
                     patch.dict(publisher.os.environ, {"OPENSSL": self.openssl})):
            mock.start()
            self.addCleanup(mock.stop)
        self.files = {}
        self.latest = "v" + LAST_SHARED
        base = {}
        checksums = b""
        for p in PLATFORMS:
            data = fixture(p, LAST_SHARED, self.sign, modern=False)
            checksums += data.pop("SHA256SUMS")
            base.update(data)
        self.files[self.latest] = {**base, "SHA256SUMS": checksums}
        for name in ("ensure_release", "find_release", "download", "upload", "publish"):
            mock = patch.object(publisher, name, getattr(self, name))
            mock.start()
            self.addCleanup(mock.stop)

    def sign(self, meta):
        source = self.key_dir / "meta"
        target = self.key_dir / "sig"
        source.write_bytes(meta)
        subprocess.run([self.openssl, "pkeyutl", "-sign", "-rawin", "-inkey", str(self.key),
                        "-in", str(source), "-out", str(target)], check=True, capture_output=True)
        return target.read_bytes()

    def ensure_release(self, repo, tag, *args, **kwargs):
        self.files.setdefault(tag, {})
        return self.find_release(repo, tag, "")

    def find_release(self, repo, tag, token):
        return {"id": tag, "assets": [{"name": n, "hash_algo": "sha256", "hash_value": hashlib.sha256(b).hexdigest()}
                                     for n, b in self.files[tag].items()]}

    def upload(self, repo, rid, tag, path, name, token, overwrite=True):
        self.assertEqual(rid, tag)
        if not overwrite and name in self.files[rid]:
            raise publisher.ApiError(409, "POST", tag, "already exists")
        self.files[rid][name] = Path(path).read_bytes()

    def download(self, repo, tag, name):
        try:
            return self.files[tag][name]
        except KeyError:
            raise urllib.error.URLError("missing test asset")

    def publish(self, repo, rel, token, latest=False, **kwargs):
        if latest:
            self.latest = rel["id"]

    def ship(self, platform, version, corrupt=False):
        tag = release_tag(platform, version)
        with tempfile.TemporaryDirectory() as tmp:
            for filename, data in fixture(platform, version, self.sign).items():
                (Path(tmp) / filename).write_bytes(data)
            (Path(tmp) / "unrelated.zip").write_bytes(b"never upload")
            if corrupt:
                (Path(tmp) / publisher.files_for(platform)[1]).write_bytes(b"bad")
            args = ["publish", "--dir", tmp, "--tag", tag, "--expect", platform, "--token", "fake"]
            with patch.object(sys, "argv", args), patch.object(publisher, "versions", return_value={platform: version}), \
                    redirect_stdout(io.StringIO()):
                self.assertEqual(publisher.main(), 0)
            self.assertEqual(self.files[tag], fixture(platform, version, self.sign))

    def check_feed(self, versions):
        files = self.files[self.latest]
        self.assertEqual(len(files), 1 + sum(3 if v == LAST_SHARED else 6 for v in versions))
        for line in files["SHA256SUMS"].decode().splitlines():
            digest, name = line.split()
            self.assertEqual(digest, hashlib.sha256(files[name]).hexdigest())
        for platform, version in zip(PLATFORMS, versions):
            expected = fixture(platform, version, self.sign, modern=version != LAST_SHARED)
            for name in expected.keys() - {"SHA256SUMS"}:
                self.assertEqual(self.files[self.latest][name], expected[name])
            binary = publisher.files_for(platform)[1]
            self.assertEqual(self.files["v" + version][binary], expected[binary])

    def test_independent_releases_and_legacy_downloads(self):
        self.ship(LINUX, "2.2.7")
        self.check_feed(["2.2.6", "2.2.7", "2.2.6"])
        self.ship(WIN, "2.2.7")
        self.check_feed(["2.2.7", "2.2.7", "2.2.6"])
        self.ship(WRT, "3.0.0")
        self.ship(LINUX, "2.2.10")
        self.ship(LINUX, "2.2.7")
        self.check_feed(["2.2.7", "2.2.10", "3.0.0"])

    def test_initial_feed_does_not_overwrite_another_platform(self):
        self.ship(WIN, "2.3.0")
        stale = {"id": self.latest, "assets": []}
        publisher.seed_feed("repo", stale, "token", LINUX)
        self.check_feed(["2.3.0", "2.2.6", "2.2.6"])

    def test_corrupt_package_never_publishes(self):
        with self.assertRaises(SystemExit):
            self.ship(WIN, "2.2.7", corrupt=True)
        self.assertEqual(set(self.files), {"v2.2.6"})

    def test_legacy_download_failure_keeps_old_manifest(self):
        self.ship(LINUX, "2.2.7")
        with patch.object(publisher, "download", side_effect=OSError("offline")), self.assertRaises(OSError):
            self.ship(WRT, "2.2.8")
        self.check_feed(["2.2.6", "2.2.7", "2.2.6"])


if __name__ == "__main__":
    unittest.main()
