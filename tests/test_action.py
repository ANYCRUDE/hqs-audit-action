"""Run offline with python3 tests/test_action.py /path/to/hqs."""

import hashlib
import io
import json
import os
import random
import runpy
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path


HERE = Path(__file__).resolve().parents[1]
HQS = Path(sys.argv.pop(1)).resolve(strict=True)


class ActionTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.src = self.root / "project's files"
        self.src.mkdir()
        (self.src / "hello.txt").write_text("Hello", encoding="utf-8")
        self.outputs = self.root / "outputs"
        self.env = dict(os.environ, HQS_BIN=str(HQS), RUNNER_TEMP=str(self.root),
                        GITHUB_OUTPUT=str(self.outputs), GITHUB_PATH=str(self.root / "path"),
                        TARGET_PATH=self.src.name, STRICT_MODE="true", SARIF_FILE="",
                        SNAPSHOT_FILE="", BASELINE_SNAP="")

    def step(self, name="audit", code=0, **options):
        self.outputs.write_text("")
        result = subprocess.run(
            [sys.executable, "-I", HERE / "scripts" / (name + ".py")],
            env={**self.env, **options}, cwd=self.root, capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(result.returncode, code, result.stderr + result.stdout)
        self.assertNotIn("Traceback", result.stderr)
        if code == 1:
            self.assertEqual(self.outputs.read_text(), "")
        return result

    def values(self):
        return dict(line.split("=", 1) for line in self.outputs.read_text().splitlines())

    def test_clean_single_capture_and_file_input(self):
        sarif = self.src / "output with spaces.sarif"
        self.step(SARIF_FILE=str(sarif), SNAPSHOT_FILE="v1.hqsnap")
        self.assertEqual(self.values(), {
            "sarif_file": str(sarif), "high_count": "0", "medium_count": "0", "skipped_count": "0",
        })
        self.assertEqual(json.loads(sarif.read_bytes())["runs"][0]["results"], [])
        first = self.root / "v1.hqsnap"
        entries = subprocess.check_output([HQS, "export", first]).splitlines()
        self.assertEqual([json.loads(line)["rel_path"] for line in entries], ["hello.txt"])
        self.step(TARGET_PATH=str(first), BASELINE_SNAP=str(first), SNAPSHOT_FILE="out/v2.hqsnap")
        self.assertNotIn("sarif_file", self.values())
        self.assertEqual(first.read_bytes(), (self.root / "out/v2.hqsnap").read_bytes())

    def test_structural_match_is_not_byte_verification(self):
        path = self.src / "hello.txt"
        path.write_bytes(b"A")
        self.step(SNAPSHOT_FILE="before.hqsnap")
        path.write_bytes(b"D")
        result = self.step(BASELINE_SNAP="before.hqsnap")
        v2 = (self.root / "before.hqsnap").read_bytes()[:8] == b"HQSNAP02"
        if v2:
            self.assertIn("HQSNAP02 compares SHA-256", result.stdout)
            self.assertEqual(self.values()["integrity_mode"], "sha256")
            self.assertEqual(self.values()["unchanged_count"], "0")
        else:
            self.assertIn("HQSNAP01 compares structure only", result.stdout)
        legacy = subprocess.check_output([HQS, "--version"], text=True).strip() == "hqs 0.2.0"
        for key, label, value in [
            ("structural_match_count", "Structural matches", "1"),
            ("byte_verified_unchanged_count", "Byte-verified unchanged", "0"),
            ("unanalyzed_count", "Unanalyzed", "0"),
        ]:
            expected = "unknown" if legacy else value
            self.assertEqual(self.values()[key], expected)
            self.assertIn(f"{label} {expected}", result.stdout)

        if v2:
            path.write_bytes(b"A")
            self.step(BASELINE_SNAP="before.hqsnap")
            self.assertEqual(self.values()["byte_verified_unchanged_count"], "1")
            subprocess.check_call([HQS, "snapshot", self.src, "--legacy", "--out", self.root / "old.snap"])
            self.step(BASELINE_SNAP="old.snap")
            self.assertEqual(self.values()["integrity_mode"], "mixed_hqs1")
            self.assertEqual(self.values()["byte_verified_unchanged_count"], "0")
        with path.open("wb") as stream:
            stream.truncate(64 * 1024 * 1024 + 1)
        result = self.step(BASELINE_SNAP="before.hqsnap")
        self.assertEqual(self.values()["unanalyzed_count"], "unknown" if legacy else "1")
        self.assertEqual(self.values()["structural_match_count"], "unknown" if legacy else "0")

    def test_strict_writes_reports_before_returning_two(self):
        self.step(SNAPSHOT_FILE="before.hqsnap")
        jpeg = bytes.fromhex("FFD8FFC0000B080020004001011100FFDA0008010100003F0012345678FFD9")
        (self.src / "a.jpg").write_bytes(jpeg + b"x" * 128)
        result = self.step(code=2, BASELINE_SNAP="before.hqsnap", SARIF_FILE="r.sarif",
                           SNAPSHOT_FILE="after.hqsnap")
        self.assertIn("New high alerts 1", result.stdout)
        self.assertEqual(self.values()["high_count"], "1")
        data = json.loads((self.root / "r.sarif").read_bytes())
        self.assertEqual(data["version"], "2.1.0")
        self.assertEqual(data["runs"][0]["results"][0]["ruleId"], "HQ002")
        self.step(TARGET_PATH="after.hqsnap", BASELINE_SNAP="before.hqsnap", STRICT_MODE="false")
        self.assertEqual(self.values()["high_count"], "1")

    def test_medium_and_skips_do_not_fail_strict(self):
        (self.src / "demo.RS").write_bytes(random.Random(34).randbytes(65536))
        with (self.src / "large.txt").open("wb") as stream:
            stream.truncate(64 * 1024 * 1024 + 1)
        result = self.step()
        self.assertEqual(self.values()["medium_count"], "1")
        self.assertEqual(self.values()["skipped_count"], "1")
        self.assertIn("::warning::", result.stdout)

    def test_preserve_previous_artifacts_on_errors(self):
        prior = self.root / "prior"
        prior.write_bytes(b"previous")
        link = self.root / "link"
        link.symlink_to(prior)
        for options in [
            {"STRICT_MODE": "typo"}, {"TARGET_PATH": "absent"},
            {"TARGET_PATH": "prior"}, {"BASELINE_SNAP": "absent"},
            {"BASELINE_SNAP": "link"}, {"SARIF_FILE": "link"},
            {"SARIF_FILE": "one\ntwo"}, {"SARIF_FILE": self.src.name},
            {"SNAPSHOT_FILE": "prior"}, {"SNAPSHOT_FILE": "prior/not-a-directory"},
        ]:
            with self.subTest(options=options):
                self.step(code=1, **{"SARIF_FILE": "prior", **options})
                self.assertEqual(prior.read_bytes(), b"previous")
        self.step(SNAPSHOT_FILE="archive.hqsnap")
        other = self.root / "other"
        os.link(self.root / "archive.hqsnap", other)
        self.step(code=1, TARGET_PATH="archive.hqsnap", SARIF_FILE="other")

    def test_strict_diff_only_and_bad_cli_protocol(self):
        # Isolate a diff-only exit, impossible to force reliably via a real current high.
        fake = self.root / "stub"
        fake.write_text("""#!/usr/bin/env python3
import json, os, sys
if sys.argv[1]=='diff':
    assert '--strict' in sys.argv
    print(json.dumps(dict(new_security_alerts=1, changes=[])))
    sys.exit(2)
print(os.environ['RESULT'])
sys.exit(int(os.environ.get('EXIT','0')))
""")
        fake.chmod(0o700)
        good = '{"high_count":0,"medium_count":0,"findings":[]}'
        opts = dict(HQS_BIN=str(fake), TARGET_PATH="stub", RESULT=good)
        result = self.step(code=2, BASELINE_SNAP="stub", **opts)
        self.assertIn("New high alerts 1", result.stdout)
        self.assertEqual(self.values()["skipped_count"], "unknown")
        for key in ("structural_match_count", "byte_verified_unchanged_count", "unanalyzed_count"):
            self.assertEqual(self.values()[key], "unknown")
        for bad in [{"RESULT": "bad JSON"}, {"EXIT": "1"}, {"EXIT": "2"},
                    {"RESULT": good.replace("0", "-1")}, {"SARIF_FILE": "report"}]:
            self.step(code=1, **{**opts, **bad})

    def test_native_assets_and_default_tags(self):
        target = runpy.run_path(str(HERE / "scripts/install.py"))["release_target"]
        for system, machine, asset, tag in [
            ("Linux", "x86_64", "hqs-linux-x86_64", "v0.2.0"),
            ("Linux", "aarch64", "hqs-linux-arm64", "v0.2.1"),
            ("Linux", "arm64", "hqs-linux-arm64", "v0.2.1"),
            ("Darwin", "arm64", "hqs-macos-arm64", "v0.2.0"),
        ]:
            self.assertEqual(target(system, machine, ""), (asset, tag))
            self.assertEqual(target(system, machine, "v0.2.2-rc1"), (asset, "v0.2.2-rc1"))
        for system, machine in [("Linux", "armv7l"), ("Darwin", "x86_64"), ("Windows", "arm64")]:
            with self.assertRaises(ValueError):
                target(system, machine, "")
        with self.assertRaisesRegex(ValueError, "no Linux arm64"):
            target("Linux", "aarch64", "v0.2.0")

    def test_release_pair_and_version(self):
        curl = self.root / "curl"
        curl.write_text("""#!/usr/bin/env python3
import os, platform, sys
from pathlib import Path
out = Path(sys.argv[-1])
assert sys.argv[-3].endswith('/' + out.name)
asset = 'hqs-macos-arm64' if sys.platform == 'darwin' else (
    'hqs-linux-arm64' if platform.machine() in ('aarch64', 'arm64') else 'hqs-linux-x86_64')
assert out.name in (asset + '.tar.gz', asset + '.sha256')
assert sys.argv[-3] == 'https://github.com/ANYCRUDE/pg_hqsphere/releases/download/' + os.environ['HQS_VERSION'] + '/' + out.name
if out.suffix == '.gz':
    out.write_bytes(Path('bundle').read_bytes())
else:
    name = out.stem + '.tar.gz'
    out.write_text(os.environ['SUM'].replace('ARCHIVE', name))
""")
        curl.chmod(0o700)
        version = subprocess.check_output([HQS, "--version"], text=True).split()[1]
        tag = "v" + version

        def bundle(name="hqs", extra=False):
            with tarfile.open(self.root / "bundle", "w:gz") as tar:
                tar.add(HQS, arcname=name, recursive=False)
                if extra == "apple":
                    payload = bytes.fromhex("0005160700020000")
                    metadata = tarfile.TarInfo("._hqs")
                    metadata.size = len(payload)
                    tar.addfile(metadata, io.BytesIO(payload))
                elif extra:
                    tar.addfile(tarfile.TarInfo("more"), io.BytesIO())
            return hashlib.sha256((self.root / "bundle").read_bytes()).hexdigest() + "  ARCHIVE\n"

        def install(code, checksum, version=tag):
            self.step("install", code, PATH=str(self.root) + os.pathsep + os.environ["PATH"],
                      SUM=checksum, HQS_VERSION=version)

        good = bundle()
        install(0, good)
        binary = Path(self.values()["binary"])
        self.assertEqual(binary.read_bytes(), HQS.read_bytes())
        self.assertEqual((self.root / "path").read_text().strip(), str(binary.parent))
        for checksum in ["0" * 64 + good[64:], good + good, good.replace("ARCHIVE", "other")]:
            install(1, checksum)
        install(1, good, "v0.0.0")
        install(1, good, "../invalid")
        install(1, bundle("wrong-name"))
        install(1, bundle(extra=True))
        if sys.platform == "darwin":
            install(0, bundle(extra="apple"))
        else:
            install(1, bundle(extra="apple"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
