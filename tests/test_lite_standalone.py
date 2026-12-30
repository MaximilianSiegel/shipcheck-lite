"""Standalone unit tests for ShipCheck Lite (zero Pro references, 100% stdlib)."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True

ROOT = Path(__file__).resolve().parent.parent
# Support both dev layout (src/shipcheck_lite.py) and packaged GitHub layout (scripts/shipcheck.py)
if (ROOT / "scripts" / "shipcheck.py").is_file():
    SCRIPTS_DIR = ROOT / "scripts"
    CLI_SCRIPT = SCRIPTS_DIR / "shipcheck.py"
else:
    SCRIPTS_DIR = ROOT / "src"
    CLI_SCRIPT = SCRIPTS_DIR / "shipcheck_lite.py"

if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from shipcheck_core.filters import has_inline_ignore, is_ignored_path, is_placeholder_value, shannon_entropy
from shipcheck_core.redactor import redact_line, redact_secret, redact_uri
from shipcheck_core.scoring import compute_score_and_gate
from shipcheck_core.models import Finding


class TestShipCheckLiteStandalone(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_dir = Path(tempfile.mkdtemp(prefix="sc_lite_test_"))

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    def test_redactor_masks_secrets_and_uris(self) -> None:
        fake_key = "".join(["sk-", "proj-", "AbCdEfGhIjKlMnOpQrStUvWx"])
        masked = redact_secret(fake_key)
        self.assertEqual(masked, "sk-pro****UvWx")
        self.assertNotIn("GhIjKl", masked)

        short_pw = "".join(["adm", "in123"])
        masked_pw = redact_secret(short_pw)
        self.assertIn("****", masked_pw)
        self.assertNotEqual(masked_pw, short_pw)

        fake_uri = "".join(["post", "gresql://user:", "MySecr3tPass!", "@db.local:5432/app"])
        masked_uri = redact_uri(fake_uri)
        self.assertNotIn("MySecr3tPass!", masked_uri)
        self.assertIn("****", masked_uri)

        pk_line = "".join(["-----BEGIN ", "RSA ", "PRIVATE KEY-----", " ABCDEF123456"])
        self.assertEqual(redact_line(pk_line), "".join(["-----BEGIN ", "RSA ", "PRIVATE KEY-----"]) + " [REDACTED]")

    def test_placeholder_and_ignore_filters(self) -> None:
        for dummy in (
            "YOUR_API_KEY",
            "YOUR_API_KEY_HERE",
            "example_token_12345",
            "changeme",
            "dummy_value",
            "placeholder_key",
            "xxxxxxxxxxxx",
            "<REDACTED>",
        ):
            self.assertTrue(is_placeholder_value(dummy), f"Expected placeholder: {dummy}")

        real_looking = "".join(["9aB2cD4eF6gH8jK0mN2pQ4rS"])
        self.assertFalse(is_placeholder_value(real_looking))
        self.assertGreaterEqual(shannon_entropy(real_looking), 3.7)

        self.assertTrue(is_ignored_path("tests/fixtures/a.py", ["tests/fixtures/*"]))
        self.assertTrue(is_ignored_path("legacy/old.py", ["legacy/"]))
        self.assertFalse(is_ignored_path("src/app.py", ["legacy/", "*.min.js"]))

        lines = [
            "TOKEN = 'abc'  # shipcheck-ignore",
            "// shipcheck-ignore-next-line: SC-SEC-017",
            "SECRET_KEY = 'xyz'",
        ]
        self.assertTrue(has_inline_ignore(lines, 0, "SC-SEC-001"))
        self.assertTrue(has_inline_ignore(lines, 2, "SC-SEC-017"))
        self.assertFalse(has_inline_ignore(lines, 2, "SC-SEC-001"))

    def test_scoring_gates(self) -> None:
        score, gate, code, _, _ = compute_score_and_gate([], ["secrets", "hygiene"])
        self.assertEqual((score, gate, code), (100, "PASS", 0))

        med_finding = Finding(
            rule_id="SC-HYG-003",
            module="hygiene",
            severity="MEDIUM",
            title_en="t",
            title_zh="t",
            description_en="d",
            description_zh="d",
            file_path=".gitignore",
            line=0,
            evidence="e",
            remediation_en="r",
            remediation_zh="r",
        )
        score, gate, code, _, _ = compute_score_and_gate([med_finding], ["secrets", "hygiene"])
        self.assertEqual((score, gate, code), (95, "WARN", 1))

        crit_finding = Finding(
            rule_id="SC-SEC-001",
            module="secrets",
            severity="CRITICAL",
            title_en="t",
            title_zh="t",
            description_en="d",
            description_zh="d",
            file_path="a.py",
            line=1,
            evidence="e",
            remediation_en="r",
            remediation_zh="r",
        )
        score, gate, code, _, _ = compute_score_and_gate([crit_finding], ["secrets", "hygiene"])
        self.assertEqual((score, gate, code), (75, "BLOCK", 2))

    def test_cli_detects_secret_and_redacts_json(self) -> None:
        secret_val = "".join(["sk-", "proj-", "9aB2cD4eF6gH8jK0mN2pQ4rS6tU8vW"])
        (self.tmp_dir / "config.py").write_text(
            f'OPENAI_API_KEY = "{secret_val}"\nDEBUG = True\n',
            encoding="utf-8",
        )
        proc = subprocess.run(
            [sys.executable, str(CLI_SCRIPT), str(self.tmp_dir), "--json"],
            capture_output=True,
            text=True,
            encoding="utf-8",
        )
        self.assertEqual(proc.returncode, 2)
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["gate"], "BLOCK")
        rule_ids = {f["rule_id"] for f in payload["findings"]}
        self.assertIn("SC-SEC-001", rule_ids)
        self.assertIn("SC-HYG-001", rule_ids)
        self.assertIn("SC-HYG-003", rule_ids)
        # Plaintext secret must never appear anywhere in JSON output
        self.assertNotIn(secret_val, proc.stdout)

    def test_cli_clean_project_passes(self) -> None:
        (self.tmp_dir / ".gitignore").write_text(".env\n", encoding="utf-8")
        (self.tmp_dir / "app.py").write_text(
            'API_KEY = "YOUR_API_KEY_HERE"\nDEBUG = False\n',
            encoding="utf-8",
        )
        proc = subprocess.run(
            [sys.executable, str(CLI_SCRIPT), str(self.tmp_dir), "--json"],
            capture_output=True,
            text=True,
            encoding="utf-8",
        )
        self.assertEqual(proc.returncode, 0)
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["score"], 100)
        self.assertEqual(payload["gate"], "PASS")
        self.assertEqual(len(payload["findings"]), 0)


if __name__ == "__main__":
    unittest.main()
