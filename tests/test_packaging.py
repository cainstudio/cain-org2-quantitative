import os
import subprocess
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class PackagingTest(unittest.TestCase):
    def test_packaging_verifier_passes(self):
        result = subprocess.run(
            [sys.executable, os.path.join(ROOT, "verify_packaging.py")],
            cwd=ROOT, capture_output=True, text=True,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_license_is_apache_2(self):
        text = open(os.path.join(ROOT, "LICENSE"), encoding="utf-8").read()
        self.assertIn("Apache License", text)
        self.assertIn("Version 2.0", text)

    def test_security_policy_has_a_contact(self):
        text = open(os.path.join(ROOT, "SECURITY.md"), encoding="utf-8").read()
        self.assertIn("@", text)


if __name__ == "__main__":
    unittest.main()
