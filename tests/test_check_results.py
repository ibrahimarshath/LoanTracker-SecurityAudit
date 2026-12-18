#!/usr/bin/env python3
"""Unit tests for Final-app scripts/check_results.py."""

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


def _semgrep_payload(
    results: list[tuple[str, str]] | None = None,
    scanned: list[str] | None = None,
    errors: list[dict] | None = None,
) -> dict:
    return {
        "results": [
            {"check_id": rule_id, "path": file_path}
            for rule_id, file_path in (results or [])
        ],
        "errors": errors or [],
        "paths": {
            "scanned": scanned if scanned is not None else ["Final-app/backend/server.js"],
        },
    }


def _zap_payload(alerts: list[tuple[str, str]] | None = None, sites: int = 1) -> dict:
    return {
        "site": [
            {
                "@name": "http://127.0.0.1:5001",
                "alerts": [
                    {"pluginid": str(i), "alert": name, "riskcode": risk}
                    for i, (name, risk) in enumerate(alerts or [], start=1000)
                ],
            }
            for _ in range(sites)
        ]
    }


def _trivy_payload(
    vulns: list[tuple[str, str]] | None = None,
    secrets: list[dict] | None = None,
    misconfigs: list[tuple[str, str, str]] | None = None,
) -> dict:
    return {
        "Results": [
            {
                "Target": "loan-tracker-test",
                "Vulnerabilities": [
                    {"VulnerabilityID": vid, "Severity": sev}
                    for sev, vid in (vulns or [])
                ],
                "Secrets": secrets or [],
                "Misconfigurations": [
                    {"ID": mid, "Severity": sev, "Status": status}
                    for sev, mid, status in (misconfigs or [])
                ],
            }
        ]
    }


def _checkov_payload(
    passed_ids: list[str] | None = None,
    failed_ids: list[str] | None = None,
) -> dict:
    return {
        "check_type": "terraform",
        "results": {
            "passed_checks": [{"check_id": cid} for cid in (passed_ids or ["CKV_DEFAULT_1"])],
            "failed_checks": [{"check_id": cid} for cid in (failed_ids or [])],
            "skipped_checks": [],
        },
    }


def _populate_clean_final_reports(base: Path) -> None:
    base.mkdir(parents=True, exist_ok=True)
    for name in ("semgrep-builtin.json", "semgrep-custom.json", "semgrep-optional-idor.json"):
        _write_json(base / name, _semgrep_payload())
    (base / "trufflehog-builtin.json").write_text("", encoding="utf-8")
    (base / "trufflehog-custom.json").write_text("", encoding="utf-8")
    _write_json(
        base / "zap-report.json",
        _zap_payload([("Storable and Cacheable Content", "0")]),
    )
    for name in ("trivy-backend.json", "trivy-frontend.json", "trivy-config.json"):
        _write_json(base / name, _trivy_payload())
    _write_json(base / "trivy-fs.json", _trivy_payload(vulns=[("MEDIUM", "CVE-2026-118764")]))
    _write_json(
        base / "checkov-terraform.json",
        _checkov_payload(
            passed_ids=["CKV_AWS_8", "CKV_AWS_79"],
            failed_ids=["CKV_AWS_158", "CKV_AWS_145", "CKV_AWS_144", "CKV_AWS_18", "CKV2_AWS_62"],
        ),
    )
    _write_json(
        base / "checkov-k8s.json",
        _checkov_payload(
            passed_ids=["CKV_K8S_20", "CKV_K8S_22"],
            failed_ids=["CKV_K8S_15", "CKV_K8S_43"],
        ),
    )


class TestCheckResultsFinalOnly(unittest.TestCase):
    expected_path = ROOT / "ci" / "expected.json"

    def test_clean_final_reports_pass(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            _populate_clean_final_reports(base)
            summary_file = base / "summary.md"
            rc = check_results.main([
                "--expected", str(self.expected_path),
                "--reports-dir", str(base),
                "--summary-file", str(summary_file),
            ])
            self.assertEqual(rc, 0)
            summary = summary_file.read_text(encoding="utf-8")
            self.assertIn("**Overall Security Gate: PASS**", summary)
            self.assertIn("| Semgrep registry |", summary)
            self.assertIn("| Semgrep optional IDOR |", summary)
            self.assertNotIn("Initial-app", summary)

    def test_semgrep_finding_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            _populate_clean_final_reports(base)
            _write_json(
                base / "semgrep-custom.json",
                _semgrep_payload(
                    results=[("semgrep-rules.stack-trace-in-error-response", "Final-app/backend/server.js")]
                ),
            )
            passed, summary, errors = check_results.evaluate_all(self.expected_path, base)
            self.assertFalse(passed)
            self.assertIn("**Overall Security Gate: FAIL**", summary)
            self.assertTrue(any("Semgrep custom" in e for e in errors))

    def test_semgrep_zero_scanned_files_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            _populate_clean_final_reports(base)
            _write_json(base / "semgrep-builtin.json", _semgrep_payload(scanned=[]))
            passed, _summary, errors = check_results.evaluate_all(self.expected_path, base)
            self.assertFalse(passed)
            self.assertTrue(any("scanned 0 file(s)" in e for e in errors))

    def test_semgrep_scanner_error_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            _populate_clean_final_reports(base)
            _write_json(
                base / "semgrep-builtin.json",
                _semgrep_payload(errors=[{"message": "Invalid config"}]),
            )
            passed, _summary, errors = check_results.evaluate_all(self.expected_path, base)
            self.assertFalse(passed)
            self.assertTrue(any("execution error" in e for e in errors))

    def test_trufflehog_finding_fails_without_exposing_secret(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            _populate_clean_final_reports(base)
            secret_marker = "SUPER_SECRET_DO_NOT_PRINT"
            (base / "trufflehog-custom.json").write_text(
                json.dumps({
                    "DetectorName": "CustomRegex",
                    "Raw": secret_marker,
                    "SourceMetadata": {"Data": {"Filesystem": {"file": "Final-app/backend/server.js"}}},
                }) + "\n",
                encoding="utf-8",
            )
            passed, summary, errors = check_results.evaluate_all(self.expected_path, base)
            self.assertFalse(passed)
            self.assertNotIn(secret_marker, summary)
            self.assertTrue(any("TruffleHog custom" in e for e in errors))

    def test_zap_prohibited_alert_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            _populate_clean_final_reports(base)
            _write_json(
                base / "zap-report.json",
                _zap_payload([("X-Content-Type-Options Header Missing", "1")]),
            )
            passed, _summary, errors = check_results.evaluate_all(self.expected_path, base)
            self.assertFalse(passed)
            self.assertTrue(any("Low alerts 1 exceed policy limit 0" in e for e in errors))

    def test_zap_empty_sites_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            _populate_clean_final_reports(base)
            _write_json(base / "zap-report.json", _zap_payload(sites=0))
            passed, _summary, errors = check_results.evaluate_all(self.expected_path, base)
            self.assertFalse(passed)
            self.assertTrue(any("0 scanned sites" in e for e in errors))

    def test_missing_report_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            _populate_clean_final_reports(base)
            (base / "trufflehog-builtin.json").unlink()
            rc = check_results.main([
                "--expected", str(self.expected_path),
                "--reports-dir", str(base),
            ])
            self.assertEqual(rc, 1)

    def test_invalid_json_report_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            _populate_clean_final_reports(base)
            (base / "zap-report.json").write_text("{invalid-json", encoding="utf-8")
            rc = check_results.main([
                "--expected", str(self.expected_path),
                "--reports-dir", str(base),
            ])
            self.assertEqual(rc, 1)

    def test_trivy_high_vulnerability_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            _populate_clean_final_reports(base)
            _write_json(
                base / "trivy-backend.json",
                _trivy_payload(vulns=[("HIGH", "CVE-2026-999999")]),
            )
            passed, _summary, errors = check_results.evaluate_all(self.expected_path, base)
            self.assertFalse(passed)
            self.assertTrue(any("Trivy backend image: HIGH vulnerabilities 1" in e for e in errors))

    def test_trivy_misconfig_high_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            _populate_clean_final_reports(base)
            _write_json(
                base / "trivy-config.json",
                _trivy_payload(misconfigs=[("HIGH", "DS-0002", "FAIL")]),
            )
            passed, _summary, errors = check_results.evaluate_all(self.expected_path, base)
            self.assertFalse(passed)
            self.assertTrue(any("Trivy misconfiguration: HIGH failures 1" in e for e in errors))

    def test_checkov_terraform_unexpected_failure_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            _populate_clean_final_reports(base)
            _write_json(
                base / "checkov-terraform.json",
                _checkov_payload(failed_ids=["CKV_AWS_158", "CKV_AWS_24"]),
            )
            passed, _summary, errors = check_results.evaluate_all(self.expected_path, base)
            self.assertFalse(passed)
            self.assertTrue(any("Checkov Terraform: unapproved failed policy ID(s): CKV_AWS_24" in e for e in errors))

    def test_checkov_kubernetes_unexpected_failure_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            _populate_clean_final_reports(base)
            _write_json(
                base / "checkov-k8s.json",
                _checkov_payload(failed_ids=["CKV_K8S_15", "CKV_K8S_16"]),
            )
            passed, _summary, errors = check_results.evaluate_all(self.expected_path, base)
            self.assertFalse(passed)
            self.assertTrue(any("Checkov Kubernetes: unapproved failed policy ID(s): CKV_K8S_16" in e for e in errors))

    def test_prowler_blocked_oidc_fails_gate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp) / "final"
            prowler = Path(tmp) / "prowler"
            _populate_clean_final_reports(base)
            _write_json(
                prowler / "prowler-status.json",
                {"status": "BLOCKED", "reason": "AWS_ROLE_ARN is not configured"},
            )
            passed, summary, errors = check_results.evaluate_all(
                self.expected_path, base, prowler_dir=prowler, prowler_job_result="failure"
            )
            self.assertFalse(passed)
            self.assertIn("BLOCKED (OIDC unconfigured)", summary)
            self.assertTrue(any("Prowler AWS Cloud Security Scan: BLOCKED" in e for e in errors))

    def test_prowler_skipped_job_fails_gate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp) / "final"
            prowler = Path(tmp) / "prowler"
            prowler.mkdir(parents=True)
            _populate_clean_final_reports(base)
            passed, summary, errors = check_results.evaluate_all(
                self.expected_path, base, prowler_dir=prowler, prowler_job_result="skipped"
            )
            self.assertFalse(passed)
            self.assertIn("SKIPPED", summary)
            self.assertTrue(any("did not succeed (job result=skipped" in e for e in errors))

    def test_prowler_complete_reports_pass_gate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp) / "final"
            prowler = Path(tmp) / "prowler"
            _populate_clean_final_reports(base)
            _write_json(
                prowler / "prowler-status.json",
                {"status": "COMPLETED", "evaluated": 109, "pass": 49, "fail": 55, "manual": 5},
            )
            (prowler / "report.csv").write_text("STATUS\nPASS\n", encoding="utf-8")
            (prowler / "report.html").write_text("<html></html>", encoding="utf-8")
            (prowler / "report.ocsf.json").write_text("[]", encoding="utf-8")
            passed, summary, _errors = check_results.evaluate_all(
                self.expected_path, base, prowler_dir=prowler, prowler_job_result="success"
            )
            self.assertTrue(passed)
            self.assertIn("| Prowler AWS Cloud Security |", summary)
            self.assertIn("Evaluated:109", summary)


if __name__ == "__main__":
    unittest.main()
