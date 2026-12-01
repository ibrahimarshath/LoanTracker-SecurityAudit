#!/usr/bin/env python3
"""Unit tests for scripts/check_results.py."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import check_results  # noqa: E402


def _write_json(path: Path, data: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2), encoding="utf-8")


def _semgrep_payload(entries: list[tuple[str, str]]) -> dict:
    return {
        "results": [
            {"check_id": rule_id, "path": file_path}
            for rule_id, file_path in entries
        ],
        "errors": [],
    }


def _zap_payload(alerts: list[tuple[str, str]]) -> dict:
    return {
        "site": [
            {
                "@name": "http://127.0.0.1:5000",
                "alerts": [
                    {"pluginid": str(i), "alert": name, "riskcode": risk}
                    for i, (name, risk) in enumerate(alerts, start=1000)
                ],
            }
        ]
    }


def _populate_valid_reports(base: Path) -> None:
    init_dir = base / "initial"
    final_dir = base / "final"
    init_dir.mkdir(parents=True, exist_ok=True)
    final_dir.mkdir(parents=True, exist_ok=True)

    # Initial Semgrep
    _write_json(
        init_dir / "semgrep-builtin.json",
        _semgrep_payload([
            ("javascript.jsonwebtoken.security.jwt-hardcode.hardcoded-jwt-secret", "Initial-app/backend/middleware/auth.js"),
            ("javascript.jsonwebtoken.security.jwt-hardcode.hardcoded-jwt-secret", "Initial-app/backend/middleware/auth.js"),
        ]),
    )
    _write_json(
        init_dir / "semgrep-custom.json",
        _semgrep_payload([
            ("semgrep-rules.stack-trace-in-error-response", "Initial-app/backend/middleware/errorHandler.js"),
            ("semgrep-rules.direct-request-body-in-create", "Initial-app/backend/routes/loans.js"),
        ]),
    )
    _write_json(
        init_dir / "semgrep-optional-idor.json",
        _semgrep_payload([
            ("semgrep-rules-optional.record-lookup-by-id-without-owner-check", "Initial-app/backend/routes/loans.js"),
            ("semgrep-rules-optional.record-lookup-by-id-without-owner-check", "Initial-app/backend/routes/loans.js"),
            ("semgrep-rules-optional.record-lookup-by-id-without-owner-check", "Initial-app/backend/routes/loans.js"),
        ]),
    )

    # Final Semgrep
    for name in ("semgrep-builtin.json", "semgrep-custom.json", "semgrep-optional-idor.json"):
        _write_json(final_dir / name, _semgrep_payload([]))

    # Initial TruffleHog (NDJSON + pretty concatenated JSON)
    th_builtin = "\n".join([
        json.dumps({"DetectorName": "Github", "SourceMetadata": {"Data": {"Filesystem": {"file": "Initial-app/deploy/deploy-notes.txt"}}}}),
        json.dumps({"DetectorName": "MongoDB", "SourceMetadata": {"Data": {"Filesystem": {"file": "Initial-app/deploy/deploy-notes.txt"}}}}),
    ])
    (init_dir / "trufflehog-builtin.json").write_text(th_builtin + "\n", encoding="utf-8")

    th_custom = "\n".join([
        json.dumps({"DetectorName": "CustomRegex", "ExtraData": {"name": "FakeClassroomSecret"}, "SourceMetadata": {"Data": {"Filesystem": {"file": "Initial-app/backend/middleware/auth.js"}}}}, indent=2),
        json.dumps({"DetectorName": "CustomRegex", "ExtraData": {"name": "LoanTrackerInternalToken"}, "SourceMetadata": {"Data": {"Filesystem": {"file": "Initial-app/deploy/internal-services.txt"}}}}, indent=2),
        json.dumps({"DetectorName": "Github", "SourceMetadata": {"Data": {"Filesystem": {"file": "Initial-app/deploy/deploy-notes.txt"}}}}, indent=2),
        json.dumps({"DetectorName": "MongoDB", "SourceMetadata": {"Data": {"Filesystem": {"file": "Initial-app/deploy/deploy-notes.txt"}}}}, indent=2),
    ])
    (init_dir / "trufflehog-custom.json").write_text(th_custom + "\n", encoding="utf-8")

    # Final TruffleHog (empty clean outputs)
    (final_dir / "trufflehog-builtin.json").write_text("", encoding="utf-8")
    (final_dir / "trufflehog-custom.json").write_text("", encoding="utf-8")

    # ZAP JSON
    _write_json(
        init_dir / "zap-report.json",
        _zap_payload([
            ("X-Content-Type-Options Header Missing", "1"),
            ("Server Leaks Information via X-Powered-By", "1"),
        ]),
    )
    _write_json(
        final_dir / "zap-report.json",
        _zap_payload([
            ("Storable and Cacheable Content", "0"),
        ]),
    )


class TestCheckResults(unittest.TestCase):
    expected_path = ROOT / "ci" / "expected.json"

    def test_expected_initial_and_clean_final_pass(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            _populate_valid_reports(base)
            summary_file = base / "summary.md"
            rc = check_results.main([
                "--expected", str(self.expected_path),
                "--reports-dir", str(base),
                "--summary-file", str(summary_file),
            ])
            self.assertEqual(rc, 0)
            summary = summary_file.read_text(encoding="utf-8")
            self.assertIn("**Overall Security Gate: PASS**", summary)
            self.assertIn("| Semgrep registry | 2 | 0 | PASS |", summary)
            self.assertIn("| TruffleHog custom | 4 | 0 | PASS |", summary)

    def test_missing_expected_initial_finding_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            _populate_valid_reports(base)
            _write_json(
                base / "initial" / "semgrep-custom.json",
                _semgrep_payload([
                    ("semgrep-rules.stack-trace-in-error-response", "Initial-app/backend/middleware/errorHandler.js"),
                ]),
            )
            passed, summary, errors = check_results.evaluate_all(self.expected_path, base)
            self.assertFalse(passed)
            self.assertIn("FAIL", summary)
            self.assertTrue(any("expected 2 findings, got 1" in e for e in errors))

    def test_new_prohibited_final_finding_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            _populate_valid_reports(base)
            _write_json(
                base / "final" / "zap-report.json",
                _zap_payload([("Content Security Policy (CSP) Header Not Set", "2")]),
            )
            passed, summary, errors = check_results.evaluate_all(self.expected_path, base)
            self.assertFalse(passed)
            self.assertIn("**Overall Security Gate: FAIL**", summary)
            self.assertTrue(any("Medium alerts 1 exceed policy limit 0" in e for e in errors))

    def test_missing_report_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            _populate_valid_reports(base)
            (base / "final" / "trufflehog-custom.json").unlink()
            rc = check_results.main([
                "--expected", str(self.expected_path),
                "--reports-dir", str(base),
            ])
            self.assertEqual(rc, 1)

    def test_invalid_json_report_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            _populate_valid_reports(base)
            (base / "final" / "semgrep-builtin.json").write_text("{not-valid-json", encoding="utf-8")
            rc = check_results.main([
                "--expected", str(self.expected_path),
                "--reports-dir", str(base),
            ])
            self.assertEqual(rc, 1)


if __name__ == "__main__":
    unittest.main()
