"""Unit tests for Repo Security Guard scanner engine."""

import json
import unittest

import scanner


class TestScanner(unittest.TestCase):
    def test_secret_detection_and_redaction(self):
        fake_gh = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
        code = f'TOKEN = "{fake_gh}"\n'
        findings = scanner.scan_content("me/app", "public", "app.py", code, "https://github.com/me/app/blob/main")
        sec = [f for f in findings if f.rule_id == "SEC-003"]
        self.assertEqual(len(sec), 1)
        self.assertEqual(sec[0].severity, "critical")
        self.assertNotIn(fake_gh, sec[0].snippet)
        self.assertIn("****", sec[0].snippet)

    def test_placeholder_suppression(self):
        code = 'api_key = "your_api_key_placeholder_value"\npassword = "example_changeme_1234"\n'
        findings = scanner.scan_content("me/app", "private", "config.py", code, "")
        self.assertEqual([f for f in findings if f.category == "secrets"], [])

    def test_private_key_block(self):
        code = "-----BEGIN RSA PRIVATE KEY-----\nMIIE...\n"
        findings = scanner.scan_content("me/app", "private", "cert.txt", code, "")
        self.assertTrue(any(f.rule_id == "SEC-001" and f.severity == "critical" for f in findings))

    def test_database_url_redacted(self):
        db = "postgres://admin:Sup3rS3cr3tPass!@db.internal:5432/prod"
        findings = scanner.scan_content("me/app", "public", "settings.py", f'DB = "{db}"\n', "")
        matches = [f for f in findings if f.rule_id == "SEC-011"]
        self.assertEqual(len(matches), 1)
        self.assertNotIn("Sup3rS3cr3tPass!", matches[0].snippet)

    def test_risky_patterns(self):
        py_code = (
            "import subprocess, yaml, hashlib\n"
            "subprocess.run(cmd, shell=True)\n"
            "data = yaml.load(raw)\n"
            "h = hashlib.md5(b'x')\n"
            "DEBUG = True\n"
        )
        findings = scanner.scan_content("me/app", "private", "server.py", py_code, "")
        ids = {f.rule_id for f in findings}
        self.assertIn("PAT-003", ids)
        self.assertIn("PAT-005", ids)
        self.assertIn("PAT-009", ids)
        self.assertIn("PAT-012", ids)

    def test_js_patterns(self):
        js_code = (
            "el.innerHTML = userHtml;\n"
            "app.use(cors());\n"
            "const rows = db.query(`SELECT * FROM users WHERE id = ${id}`);\n"
        )
        findings = scanner.scan_content("me/web", "public", "src/index.js", js_code, "")
        ids = {f.rule_id for f in findings}
        self.assertIn("PAT-010", ids)
        self.assertIn("PAT-011", ids)
        self.assertIn("PAT-008", ids)

    def test_hygiene_checks(self):
        paths = [".env", ".env.example", "package.json", "src/index.js"]
        findings = scanner.scan_hygiene("me/web", "public", paths, {"has_security_policy": False}, "https://github.com/me/web/blob/main")
        ids = {f.rule_id for f in findings}
        self.assertIn("HYG-001", ids)
        self.assertIn("HYG-010", ids)  # missing .gitignore
        self.assertIn("HYG-011", ids)  # missing lockfile
        self.assertIn("HYG-012", ids)  # missing SECURITY.md on public
        # Ensure .env.example was NOT flagged as HYG-001
        env_hits = [f for f in findings if f.rule_id == "HYG-001"]
        self.assertEqual([f.file for f in env_hits], [".env"])

    def test_dependency_parsing_and_offline_check(self):
        pkg = json.dumps({"dependencies": {"lodash": "4.17.20", "left-pad": "*"}})
        pinned, risky = scanner.parse_dependencies("package.json", pkg)
        self.assertIn(("npm", "lodash", "4.17.20"), pinned)
        self.assertTrue(any(name == "left-pad" for name, _, _ in risky))

        findings, osv_ok = scanner.scan_dependencies("me/app", "public", "package.json", pkg, "", use_osv=False)
        self.assertTrue(osv_ok)
        self.assertTrue(any(f.rule_id == "DEP-001" for f in findings))

    def test_requirements_parsing(self):
        req = "pyyaml==5.3.1\nrequests\n# comment\n"
        pinned, risky = scanner.parse_dependencies("requirements.txt", req)
        self.assertEqual(pinned, [("PyPI", "pyyaml", "5.3.1")])
        self.assertEqual(risky[0][0], "requests")

    def test_skip_vendor_and_binaries(self):
        self.assertFalse(scanner.should_scan_path("node_modules/pkg/index.js"))
        self.assertFalse(scanner.should_scan_path("assets/logo.png"))
        self.assertFalse(scanner.should_scan_path("dist/app.min.js"))
        self.assertTrue(scanner.should_scan_path("src/api/auth.ts"))
        self.assertTrue(scanner.should_scan_path(".github/workflows/ci.yml"))


if __name__ == "__main__":
    unittest.main()
