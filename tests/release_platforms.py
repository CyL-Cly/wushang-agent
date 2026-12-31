"""Offline regression tests for platform releases. No credentials or network."""
import hashlib
import io
import json
from pathlib import Path
import sys
import subprocess
import urllib.parse
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest.mock import patch, Mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packaging"))
import release
from platform_versions import PLATFORMS, parse_tag, release_tag, LAST_SHARED

WIN, LINUX, WRT = PLATFORMS


def fixture(platform, version, signer, modern=True):
    archive, binary, manifest = release.files_for(platform)
    data = (platform + version).encode()
    digest = hashlib.sha256(data).hexdigest()
    meta = f"wushang-v1 {platform} {version} {len(data)} {digest}\n".encode()
    result = {binary: data, archive: b"package" + data, manifest: signer(meta) + meta}
    if modern:
        blob = result[archive]
        meta = f"wushang-archive-v1 {platform} {version} {len(blob)} {hashlib.sha256(blob).hexdigest()}\n".encode()
        result[release.archive_manifest_for(platform)] = signer(meta) + meta
        for name in release.attestation_for(platform):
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
        workflow = (ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8")
        self.assertIn("tags: ['linux-v*', 'openwrt-v*']", workflow)
        self.assertNotIn("windows-v", workflow)
        self.assertIn("group: wushang-release", workflow)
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
                patch.object(release, "get_remote_slug", return_value=release.UPDATE_SLUG), \
                patch.object(release, "get_gh_token", return_value="fake"), \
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
            self.assertEqual(pushes, ["main", "refs/tags/linux-v2.2.10"])

    def test_only_wait_for_requested_job(self):
        for platform in PLATFORMS:
            with patch.object(release, "fetch_gh_run_state", return_value=(
                    dict(status="completed", conclusion="success", step="", url="run"), "")) as gh, \
                    redirect_stdout(io.StringIO()):
                self.assertTrue(release.watch_release(release_tag(platform, "2.2.7"), "", "", timeout_min=0))
                self.assertEqual(gh.called, platform != WIN)

    def test_match_tag_even_for_same_commit(self):
        runs = [{"head_branch": tag, "head_sha": "same", "status": "completed", "id": i}
                for i, tag in enumerate(("linux-v2.3.0", "openwrt-v2.3.0"))]
        with patch.object(release, "gh_json", return_value=(200, {"workflow_runs": runs})):
            state, _ = release.fetch_gh_run_state("repo", "openwrt-v2.3.0", "token", "same")
            self.assertEqual(state["id"], 1)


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
        for mock in (patch.object(release, "extract_update_pubkey_pem", return_value=public),
                     patch.object(release, "gh_json", self.api),
                     patch.object(release, "http_request", self.http)):
            mock.start()
            self.addCleanup(mock.stop)
        self.files = {}
        self.latest = None
        self.draft = None

    def sign(self, meta):
        source = self.key_dir / "meta"
        target = self.key_dir / "sig"
        source.write_bytes(meta)
        subprocess.run([self.openssl, "pkeyutl", "-sign", "-rawin", "-inkey", str(self.key),
                        "-in", str(source), "-out", str(target)], check=True, capture_output=True)
        return target.read_bytes()

    def api(self, method, path, token, data=None):
        if method == "POST":
            self.assertTrue(data["draft"])
            self.draft = data["tag_name"]
            self.files[self.draft] = {}
            return 201, self.metadata(self.draft)
        if method == "PATCH":
            self.assertEqual(data["make_latest"], "true")
            self.assertFalse(data["draft"])
            self.latest, self.draft = self.draft, None
            return 200, self.metadata(self.latest)
        if "?" in path:
            return 200, []
        tag = path.split("/")[-1]
        if tag == "latest":
            tag = self.latest
        return (200, self.metadata(tag)) if tag in self.files else (404, None)

    def metadata(self, tag):
        return dict(id=tag, tag_name=tag, draft=tag == self.draft, prerelease=False,
                    upload_url="https://uploads.github.com/test", assets=[
                        dict(name=k, digest="sha256:" + hashlib.sha256(v).hexdigest())
                        for k, v in self.files[tag].items()])

    def http(self, method, url, **kwargs):
        if method == "POST":
            self.assertTrue(self.draft)
            name = urllib.parse.parse_qs(urllib.parse.urlparse(url).query)["name"][0]
            self.files[self.draft][name] = kwargs["raw"]
            return 201, b""
        tag, name = url.split("/")[-2:]
        if "/latest/download/" in url:
            tag = self.latest
        self.assertNotIn("Authorization", kwargs.get("headers", {}))
        return 200, self.files[tag][name]

    def ship(self, platform, version, corrupt=False):
        tag = release_tag(platform, version)
        with tempfile.TemporaryDirectory() as tmp, redirect_stdout(io.StringIO()), \
                redirect_stderr(io.StringIO()), patch.object(release, "versions", return_value={platform: version}):
            directory = Path(tmp)
            for name, blob in fixture(platform, version, self.sign).items():
                (directory / name).write_bytes(blob)
            (directory / "other.zip").write_bytes(b"never upload")
            if corrupt:
                (directory / release.files_for(platform)[1]).write_bytes(b"bad")
            release.publish("repo", "token", tag, "notes", directory)
            self.assertEqual(self.latest, tag)
            self.assertNotIn("other.zip", self.files[tag])
            self.assertTrue(release.verify_release(tag, "repo", "token"))

    def test_per_platform_manifests_and_immutable_payloads(self):
        for p, v in [(WIN, "2.2.13"), (LINUX, "2.3.11"), (WRT, "2.2.15"), (WIN, "2.2.14")]:
            self.ship(p, v)
        feed = self.files[self.latest]
        for p, v in zip(PLATFORMS, ("2.2.14", "2.3.11", "2.2.15")):
            archive, binary, manifest = release.files_for(p)
            previous = self.files[release_tag(p, v)]
            for name in (manifest, release.archive_manifest_for(p)):
                self.assertEqual(feed[name], previous[name])
            if p != WIN:
                self.assertNotIn(archive, feed)
                self.assertNotIn(binary, feed)
        with self.assertRaises(SystemExit):
            self.ship(LINUX, "2.3.10")
        self.assertEqual(self.latest, "windows-v2.2.14")

    def test_corruption_never_publishes(self):
        with self.assertRaises(SystemExit):
            self.ship(WIN, "2.2.13", corrupt=True)
        self.assertFalse(self.files)
        self.ship(WIN, "2.2.13")
        self.files[self.latest][release.archive_manifest_for(WIN)] = b"x" * 100
        with self.assertRaises(SystemExit):
            self.ship(LINUX, "2.3.11")
        self.assertEqual(self.latest, "windows-v2.2.13")


if __name__ == "__main__":
    unittest.main()
