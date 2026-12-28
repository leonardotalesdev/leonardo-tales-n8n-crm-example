"""Offline developer checks. Run with python3 -I -S -B tests/test_lab.py.

Only the Python CLI is invoked. Every test has a private copy of the package
in /tmp. Existing runs, local profiles and unlisted files are never copied.
"""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


PACKAGE = Path(__file__).resolve().parents[1]


def snapshot(root):
    """Record names and bytes in the disposable copy, including empty folders."""
    result = {}
    for path in root.rglob("*"):
        if path.is_symlink():
            raise AssertionError("Unexpected link in fixture")
        result[path.relative_to(root)] = (
            None if path.is_dir() else hashlib.sha256(path.read_bytes()).digest()
        )
    return result


class LabTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="crm-lab-test-", dir="/tmp")
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name) / "developer copy"
        self.root.mkdir(mode=0o700)
        manifest = PACKAGE / "SHA256SUMS"
        self.assertFalse(manifest.is_symlink())
        data = manifest.read_bytes()
        for line in data.decode("utf-8").splitlines():
            expected, name = line.split("  ", 1)
            rel = Path(name)
            self.assertFalse(rel.is_absolute() or ".." in rel.parts)
            self.assertFalse(set(rel.parts) & {"runs", ".git", "__pycache__", ".pytest_cache"})
            src = PACKAGE / rel
            self.assertEqual(src.resolve(strict=True), src)
            self.assertTrue(src.is_file())
            payload = src.read_bytes()
            self.assertEqual(hashlib.sha256(payload).hexdigest(), expected, name)
            dest = self.root / rel
            dest.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            with dest.open("xb") as stream:
                stream.write(payload)
        (self.root / "SHA256SUMS").write_bytes(data)

    def cli(self, *args, reject=False, data=""):
        result = subprocess.run(
            [sys.executable, "-I", "-S", "-B", "lab.py", *args],
            cwd=self.root, input=data, capture_output=True,
            text=True, timeout=30,
        )
        if reject:
            self.assertGreater(result.returncode, 0, args)
        else:
            self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout.strip()

    def prepare(self, profile):
        run = self.cli("prepare", profile)
        self.assertRegex(run, rf"^{profile}-[0-9a-f]{{12}}$")
        path = self.root / "runs" / run
        self.assertEqual(path.resolve(strict=True), path)
        self.assertEqual(path.stat().st_mode & 0o777, 0o700)
        for folder in ("gateway/evidence", "n8n/home", "n8n/profile", "n8n/evidence",
                       "ipc", "operator/submitted", "docker-cli-gateway", "docker-cli-n8n"):
            self.assertEqual(list((path / folder).iterdir()), [], folder)
        for name in ("trusted/probe/spec.json", "client/pin.json"):
            self.assertEqual(json.loads((path / name).read_bytes())["run"], run)
        self.cli("preflight", run)
        return path

    def test_relocate_and_prepare_again(self):
        self.cli("check")
        first = self.prepare("recovery")
        before = snapshot(first)
        second = self.prepare("recovery")
        third = self.prepare("evidence")
        self.assertEqual(len({first, second, third}), 3)
        self.cli("check")
        self.cli("preflight", first.name)
        self.assertEqual(snapshot(first), before)

    def test_wrong_profile_and_path_aliases(self):
        path = self.prepare("recovery")
        before = snapshot(self.root)
        self.cli("prepare", "unknown", reject=True)
        for alias in (str(path), "../runs/" + path.name, path.name + "/.", "missing"):
            self.cli("preflight", alias, reject=True)
        self.assertEqual(snapshot(self.root), before)

    def test_incomplete_is_not_accepted(self):
        path = self.prepare("evidence")
        before = snapshot(self.root)
        self.cli("ready", path.name, reject=True)
        self.cli("verify", path.name, reject=True)
        self.assertEqual(snapshot(self.root), before)

    def test_one_claim_per_run(self):
        path = self.prepare("recovery")
        self.cli("claim", path.name)
        before = snapshot(self.root)
        self.cli("claim", path.name, reject=True)
        self.cli("verify", path.name, reject=True)
        self.assertEqual(snapshot(self.root), before)

    def test_image_record_rejects_wrong_identity(self):
        # Parser fixture only. No Docker, launch or human decision.
        path = self.prepare("recovery")
        self.cli("claim", path.name)
        cid = "a" * 64
        image = json.loads((path / "client/pin.json").read_bytes())["imageId"]
        args = ("inspect", path.name, "gateway")
        self.cli("started", path.name, "gateway", data=cid + "\n")
        fields = [cid, image, "/lt-" + path.name + "-gateway",
                  f"{os.getuid()}:{os.getgid()}", "none", "true", "true"]
        for i, wrong in enumerate(["b"*64, "sha256:"+"0"*64, "/foreign", "0:0",
                                   "bridge", "false", "false"]):
            bad = fields.copy()
            bad[i] = wrong
            self.cli(*args, data=" ".join(bad) + "\n", reject=True)
            self.assertFalse((path / "gateway.json").exists())
        self.cli(*args, data=" ".join(fields) + "\n")
        self.cli(*args, data=" ".join(fields) + "\n", reject=True)
        self.cli("verify", path.name, reject=True)

    def test_preserve_existing_evidence(self):
        path = self.prepare("evidence")
        (path / "gateway/evidence/previous.json").write_bytes(b"{}\n")
        before = snapshot(path)
        self.cli("preflight", path.name, reject=True)
        self.cli("claim", path.name, reject=True)
        self.assertEqual(snapshot(path), before)

    def test_reject_redirected_directory(self):
        path = self.prepare("recovery")
        original = path / "operator/submitted"
        target = self.root.parent / "redirected"
        original.rename(target)
        original.symlink_to(target, target_is_directory=True)
        self.cli("preflight", path.name, reject=True)
        self.cli("claim", path.name, reject=True)
        self.assertEqual(list(target.iterdir()), [])
        self.assertTrue(original.is_symlink())

    def test_reject_modified_run_code(self):
        path = self.prepare("evidence")
        with (path / "client/run.mjs").open("ab") as stream:
            stream.write(b"\n// modified fixture\n")
        self.cli("preflight", path.name, reject=True)
        self.cli("claim", path.name, reject=True)

    def test_reject_corrupt_manifest(self):
        manifest = self.root / "SHA256SUMS"
        data = manifest.read_bytes()
        manifest.write_bytes((b"0" if data[:1] != b"0" else b"1") + data[1:])
        self.cli("check", reject=True)
        self.cli("prepare", "recovery", reject=True)

    def test_reject_modified_template(self):
        with (self.root / "recovery/client/run.mjs").open("ab") as stream:
            stream.write(b"\n// modified template\n")
        self.cli("check", reject=True)
        self.cli("prepare", "recovery", reject=True)


if __name__ == "__main__":
    os.umask(0o077)
    unittest.main(verbosity=2)
