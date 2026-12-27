import hashlib
import subprocess
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
STOCK = ROOT / "bins" / "securityd"
PATCHER = ROOT / "patch_securityd_weakload.py"
REHASH = ROOT / "userland" / "liter8" / "resign_pagehashes.py"
VERIFY = ROOT / "verify_userland_signature.py"


class SecuritydWeakLoadTests(unittest.TestCase):
    def test_patch_and_repair_page_hashes(self):
        self.assertEqual(
            hashlib.sha256(STOCK.read_bytes()).hexdigest(),
            "8033ff23ad607b52fc2d952c9019642f885f4b1f20d25d69d92b4b7511e5eacf",
        )
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "securityd"
            subprocess.run(
                ["python3", str(PATCHER), str(STOCK), str(output)],
                check=True,
                cwd=ROOT,
            )
            subprocess.run(
                ["python3", str(REHASH), str(output), "--apply"],
                check=True,
                cwd=ROOT,
                stdout=subprocess.DEVNULL,
            )
            subprocess.run(
                ["python3", str(VERIFY), str(output)],
                check=True,
                cwd=ROOT,
                stdout=subprocess.DEVNULL,
            )
            self.assertEqual(output.stat().st_size, STOCK.stat().st_size)
            self.assertEqual(
                hashlib.sha256(output.read_bytes()).hexdigest(),
                "087c65d9ccb32f70e2a27dbcc04148ac6b9bd6c1fbe71f0988c4f78ee46dcfc3",
            )


if __name__ == "__main__":
    unittest.main()
