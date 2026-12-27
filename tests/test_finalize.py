"""Offline checks for the normal-boot finalizer; never opens SSH."""

import importlib.util
import shutil
import subprocess
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("xra1n_finalize", ROOT / "tools/xra1n-finalize.py")
assert SPEC is not None and SPEC.loader is not None
finalizer = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(finalizer)


class FinalizerTests(unittest.TestCase):
    def test_preferenceloader_deb_is_pinned(self):
        self.assertTrue(finalizer.PREF_DEB.is_relative_to(
            ROOT / "install-bundle/iphone11,8-22H390"))
        self.assertEqual(finalizer.hashlib.sha256(finalizer.PREF_DEB.read_bytes()).hexdigest(),
                         finalizer.PREF_DEB_SHA)

    def test_preferenceloader_package_identity_and_payload(self):
        if not shutil.which("dpkg-deb"):
            self.skipTest("dpkg-deb is not available on this host")
        lines = subprocess.check_output([
            "dpkg-deb", "-f", str(finalizer.PREF_DEB),
            "Package", "Version", "Architecture", "Provides", "Conflicts", "Replaces",
        ], text=True).splitlines()
        fields = dict(line.split(": ", 1) for line in lines)
        self.assertEqual([fields[name] for name in ("Package", "Version", "Architecture")],
                         ["com.tune.preferenceloader", "2.3.3-14", "iphoneos-arm64"])
        self.assertTrue(all("preferenceloader" in fields[name]
                            for name in ("Provides", "Conflicts", "Replaces")))
        import tempfile
        with tempfile.TemporaryDirectory() as temporary:
            subprocess.run(["dpkg-deb", "-x", str(finalizer.PREF_DEB), temporary], check=True)
            source = Path(temporary) / "var/jb/Library/MobileSubstrate/DynamicLibraries"
            self.assertEqual(finalizer.hashlib.sha256((source / "PreferenceLoader.dylib").read_bytes()).hexdigest(),
                             finalizer.PREF_PAYLOAD_SHA)
            self.assertEqual(finalizer.hashlib.sha256((source / "PreferenceLoader.plist").read_bytes()).hexdigest(),
                             finalizer.PREF_PLIST_SHA)

    def test_newterm_helpers_are_pinned(self):
        bundle = ROOT / "install-bundle/iphone11,8-22H390"
        for path, want in (
            (finalizer.NEWTERM_LOGIN, finalizer.NEWTERM_LOGIN_SHA),
            (finalizer.NEWTERM_HELPER, finalizer.NEWTERM_HELPER_SHA),
        ):
            with self.subTest(path=path.name):
                self.assertTrue(path.is_relative_to(bundle))
                self.assertEqual(
                    finalizer.hashlib.sha256(path.read_bytes()).hexdigest(), want)

    def test_check_and_apply_render_valid_shell(self):
        real_run = subprocess.run
        for mode in ("--check", "--apply"):
            with self.subTest(mode=mode):
                with patch.object(sys, "argv", ["xra1n-finalize.py", mode]), \
                     patch.object(finalizer.subprocess, "run") as mocked:
                    mocked.return_value.returncode = 0
                    self.assertEqual(finalizer.main(), 0)
                    script = mocked.call_args.kwargs["input"]
                self.assertEqual(real_run(["/bin/sh", "-n"], input=script).returncode, 0)
                self.assertIn(b"PreferenceLoader_2.3.3-14_rootless_arm64.deb", script)
                self.assertIn(b"com.tune.preferenceloader", script)
                self.assertIn(b"2.3.3-14 install ok installed", script)
                self.assertIn(b"pref_old_signed_sha=", script)
                self.assertIn(b"unknown ElleKit PreferenceLoader dylib", script)
                self.assertIn(b"pref_target=/var/jb/usr/lib/TweakInject", script)
                self.assertIn(b'pref_dst_dylib="$pref_target/PreferenceLoader.dylib"', script)
                self.assertIn(f"sileo_sha={finalizer.SILEO_BINARY_SHA256}".encode(), script)
                self.assertIn(b"uicache -i org.coolstar.SileoStore", script)
                self.assertIn(b"grep -Fxq 'Path: /Applications/Sileo.app'", script)
                self.assertIn(b"uicache -p /Applications/Sileo.app", script)
                self.assertNotIn(b"uicache -u /var/jb/Applications/Sileo.app", script)
                self.assertLess(script.index(b"apt-get check"),
                                script.index(b"uicache -p /Applications/Sileo.app"))
                self.assertIn(b"apt-get update || fail 'APT package-list refresh failed'",
                              script)
                self.assertLess(script.index(b"apt-get update"),
                                script.index(b"apt-get -s -f install"))
                # Without --newterm-root the appfix block must be gated off and
                # must carry no base64 payload for the two helpers.
                self.assertIn(b"newterm_requested=0", script)
                self.assertIn(b"newterm_login_data=''", script)
                self.assertIn(b"newterm_helper_data=''", script)

    def test_newterm_root_flag_arms_block(self):
        real_run = subprocess.run
        for mode in ("--check", "--apply"):
            with self.subTest(mode=mode):
                with patch.object(
                    sys, "argv", ["xra1n-finalize.py", mode, "--newterm-root"]
                ), patch.object(finalizer.subprocess, "run") as mocked:
                    mocked.return_value.returncode = 0
                    self.assertEqual(finalizer.main(), 0)
                    script = mocked.call_args.kwargs["input"]
                self.assertEqual(real_run(["/bin/sh", "-n"], input=script).returncode, 0)
                self.assertIn(b"newterm_requested=1", script)
                self.assertIn(
                    f"newterm_login_sha={finalizer.NEWTERM_LOGIN_SHA}".encode(),
                    script,
                )
                self.assertIn(
                    f"newterm_helper_sha={finalizer.NEWTERM_HELPER_SHA}".encode(),
                    script,
                )
                # Payloads should be present and plausibly large (base64 of the
                # ~165KB helpers).
                self.assertIn(b"newterm_login_data='", script)
                self.assertIn(b"newterm_helper_data='", script)
                self.assertNotIn(b"newterm_login_data=''", script)
                self.assertNotIn(b"newterm_helper_data=''", script)
                # Device-side flow: marker, backup discipline, staged install.
                self.assertIn(
                    b"newterm_app_binary=/var/jb/Applications/NewTerm.app/NewTerm",
                    script,
                )
                self.assertIn(b".liter8-real", script)
                self.assertIn(b".xra1n-new", script)
                # Hard refusal when NewTerm is absent (soft branch must be gone).
                self.assertIn(
                    b"fail 'NewTerm is not installed; install it from Sileo "
                    b"first, then re-run with --newterm-root'",
                    script,
                )
                self.assertNotIn(
                    b"NewTerm not installed; --newterm-root cannot verify", script
                )


if __name__ == "__main__":
    unittest.main()
