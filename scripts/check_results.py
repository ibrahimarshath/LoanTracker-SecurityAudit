#!/usr/bin/env python3
"""Final-app security report validator and CI gate for LoanTracker."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any


class ReportError(Exception):
    """Raised when a required security report is missing, empty, or malformed."""


def load_json_file(path: Path, label: str) -> Any:
    """Load and parse a strict JSON document."""
    if not path.is_file():
        raise ReportError(f"Missing {label} report: {path}")
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ReportError(f"Unable to read {label} report ({path}): {exc}") from exc
    if not raw.strip():
        raise ReportError(f"Empty {label} report (expected JSON): {path}")
    try:
        return json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ReportError(f"Invalid JSON in {label} report ({path}): {exc}") from exc


def parse_semgrep_report(path: Path, label: str) -> dict[str, Any]:
    """Parse a Semgrep JSON report and check scan execution metadata."""
    data = load_json_file(path, label)
    if not isinstance(data, dict) or not isinstance(data.get("results"), list):
        raise ReportError(f"Invalid Semgrep JSON structure in {label} report: {path}")

    scan_errors = data.get("errors", [])
    if not isinstance(scan_errors, list):
        raise ReportError(f"Invalid Semgrep errors field in {label} report: {path}")

    scanned = data.get("paths", {}).get("scanned", [])
    if not isinstance(scanned, list):
        raise ReportError(f"Invalid Semgrep paths.scanned field in {label} report: {path}")

    results = data["results"]
    rules: list[str] = []
    paths: list[str] = []
    for item in results:
        if not isinstance(item, dict):
            raise ReportError(f"Invalid Semgrep result entry in {label} report: {path}")
        if item.get("check_id"):
            rules.append(str(item["check_id"]))
        if item.get("path"):
            paths.append(str(item["path"]).replace("\\", "/"))

    return {
        "count": len(results),
        "rules": rules,
        "paths": paths,
        "scanned_count": len(scanned),
        "scanner_errors": len(scan_errors),
    }


def _decode_trufflehog_stream(raw: str, path: Path, label: str) -> list[dict[str, Any]]:
    """Decode NDJSON, concatenated JSON objects, or a JSON array safely."""
    stripped = raw.strip()
    if not stripped:
        return []

    if stripped.startswith("["):
        try:
            parsed = json.loads(stripped)
        except json.JSONDecodeError as exc:
            raise ReportError(f"Invalid JSON array in {label} report ({path}): {exc}") from exc
        if not isinstance(parsed, list):
            raise ReportError(f"Expected list in {label} report: {path}")
        items = parsed
    else:
        decoder = json.JSONDecoder()
        items = []
        idx = 0
        length = len(stripped)
        while idx < length:
            while idx < length and stripped[idx].isspace():
                idx += 1
            if idx >= length:
                break
            try:
                obj, next_idx = decoder.raw_decode(stripped, idx)
            except json.JSONDecodeError as exc:
                raise ReportError(
                    f"Invalid JSON in {label} report ({path}) at offset {idx}: {exc}"
                ) from exc
            items.append(obj)
            idx = next_idx

    for entry in items:
        if not isinstance(entry, dict):
            raise ReportError(f"Invalid TruffleHog entry in {label} report: {path}")
    return items


def parse_trufflehog_report(path: Path, label: str) -> dict[str, Any]:
    """Parse a TruffleHog JSON/NDJSON report without exposing secret values."""
    if not path.is_file():
        raise ReportError(f"Missing {label} report: {path}")
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ReportError(f"Unable to read {label} report ({path}): {exc}") from exc

    findings = _decode_trufflehog_stream(raw, path, label)
    detectors: list[str] = []
    paths: list[str] = []

    for item in findings:
        detector = item.get("DetectorName")
        if detector:
            detectors.append(str(detector))
        fs_data = item.get("SourceMetadata", {}).get("Data", {}).get("Filesystem", {})
        if isinstance(fs_data, dict) and fs_data.get("file"):
            paths.append(str(fs_data["file"]).replace("\\", "/"))

    return {
        "count": len(findings),
        "detectors": detectors,
        "paths": paths,
    }


def parse_zap_report(path: Path, label: str) -> dict[str, Any]:
    """Parse an OWASP ZAP JSON report (-J output) and count alerts by riskcode."""
    data = load_json_file(path, label)
    if not isinstance(data, dict):
        raise ReportError(f"Invalid ZAP JSON structure in {label} report: {path}")

    alerts: list[dict[str, Any]] = []
    site_count = 0
    if isinstance(data.get("site"), list):
        site_count = len(data["site"])
        for site in data["site"]:
            if not isinstance(site, dict):
                raise ReportError(f"Invalid site object in {label} report: {path}")
            site_alerts = site.get("alerts", [])
            if not isinstance(site_alerts, list):
                raise ReportError(f"Invalid alerts list in {label} report: {path}")
            alerts.extend(site_alerts)
    elif isinstance(data.get("alerts"), list):
        site_count = 1
        alerts.extend(data["alerts"])
    else:
        raise ReportError(f"Missing 'site' or 'alerts' key in {label} report: {path}")

    counts = {"high": 0, "medium": 0, "low": 0, "informational": 0}
    risk_map = {"3": "high", "2": "medium", "1": "low", "0": "informational"}

    for alert in alerts:
        if not isinstance(alert, dict):
            raise ReportError(f"Invalid alert entry in {label} report: {path}")
        code = str(alert.get("riskcode", "")).strip()
        bucket = risk_map.get(code)
        if bucket is None:
            raise ReportError(f"Unknown riskcode '{code}' in {label} report: {path}")
        counts[bucket] += 1

    return {
        **counts,
        "total": sum(counts.values()),
        "site_count": site_count,
    }


def _evaluate_semgrep(name: str, data: dict[str, Any], cfg: dict[str, Any]) -> tuple[bool, list[str]]:
    errors: list[str] = []
    if data["scanner_errors"] > 0:
        errors.append(f"Semgrep {name}: scanner reported {data['scanner_errors']} execution error(s)")

    min_scanned = cfg.get("min_scanned_files", 1)
    if data["scanned_count"] < min_scanned:
        errors.append(
            f"Semgrep {name}: scanned {data['scanned_count']} file(s), expected >= {min_scanned}"
        )

    max_count = cfg.get("max_count", 0)
    if data["count"] > max_count:
        errors.append(
            f"Semgrep {name}: found {data['count']} finding(s), expected <= {max_count}"
        )
    return (len(errors) == 0), errors


def _evaluate_trufflehog(name: str, data: dict[str, Any], cfg: dict[str, Any]) -> tuple[bool, list[str]]:
    errors: list[str] = []
    max_count = cfg.get("max_count", 0)
    if data["count"] > max_count:
        errors.append(
            f"TruffleHog {name}: found {data['count']} secret(s), expected <= {max_count}"
        )
    return (len(errors) == 0), errors


def _evaluate_zap(data: dict[str, Any], cfg: dict[str, Any]) -> tuple[bool, list[str]]:
    errors: list[str] = []
    if cfg.get("require_non_empty_sites", True) and data["site_count"] < 1:
        errors.append("OWASP ZAP: report contains 0 scanned sites (target unreachable or scan failed)")

    for level, key in [("High", "max_high"), ("Medium", "max_medium"), ("Low", "max_low")]:
        limit = cfg.get(key, 0)
        actual = data[level.lower()]
        if actual > limit:
            errors.append(f"OWASP ZAP: {level} alerts {actual} exceed policy limit {limit}")

    allow_info = cfg.get("allow_informational", True)
    max_info = cfg.get("max_informational")
    if not allow_info and data["informational"] > 0:
        errors.append(f"OWASP ZAP: Informational alerts {data['informational']} not allowed")
    elif max_info is not None and data["informational"] > max_info:
        errors.append(f"OWASP ZAP: Informational alerts {data['informational']} exceed limit {max_info}")

    return (len(errors) == 0), errors


def evaluate_all(expected_path: Path, reports_dir: Path) -> tuple[bool, str, list[str]]:
    """Validate all Final-app reports and return (passed, markdown_summary, errors)."""
    expected = load_json_file(expected_path, "expected config")
    if not isinstance(expected, dict):
        raise ReportError(f"Expected config must be a JSON object: {expected_path}")

    rows: list[tuple[str, str, str, str]] = []
    all_errors: list[str] = []

    # 1. Semgrep Registry
    sg_reg = parse_semgrep_report(reports_dir / "semgrep-builtin.json", "Final-app Semgrep registry")
    ok, errs = _evaluate_semgrep("registry", sg_reg, expected["semgrep"]["registry"])
    rows.append((
        "Semgrep registry",
        f"<= {expected['semgrep']['registry']['max_count']} findings",
        f"{sg_reg['count']} ({sg_reg['scanned_count']} files)",
        "PASS" if ok else "FAIL",
    ))
    all_errors.extend(errs)

    # 2. Semgrep Custom
    sg_cust = parse_semgrep_report(reports_dir / "semgrep-custom.json", "Final-app Semgrep custom")
    ok, errs = _evaluate_semgrep("custom", sg_cust, expected["semgrep"]["custom"])
    rows.append((
        "Semgrep custom",
        f"<= {expected['semgrep']['custom']['max_count']} findings",
        f"{sg_cust['count']} ({sg_cust['scanned_count']} files)",
        "PASS" if ok else "FAIL",
    ))
    all_errors.extend(errs)

    # 3. Semgrep Optional IDOR
    idor_cfg = expected["semgrep"].get("optional_idor", {})
    if idor_cfg.get("enabled", False):
        sg_idor = parse_semgrep_report(
            reports_dir / "semgrep-optional-idor.json", "Final-app Semgrep optional IDOR"
        )
        ok, errs = _evaluate_semgrep("optional IDOR", sg_idor, idor_cfg)
        rows.append((
            "Semgrep optional IDOR",
            f"<= {idor_cfg['max_count']} findings",
            f"{sg_idor['count']} ({sg_idor['scanned_count']} files)",
            "PASS" if ok else "FAIL",
        ))
        all_errors.extend(errs)

    # 4. TruffleHog Built-in
    th_bi = parse_trufflehog_report(reports_dir / "trufflehog-builtin.json", "Final-app TruffleHog built-in")
    ok, errs = _evaluate_trufflehog("built-in", th_bi, expected["trufflehog"]["builtin"])
    rows.append((
        "TruffleHog built-in",
        f"<= {expected['trufflehog']['builtin']['max_count']} findings",
        str(th_bi["count"]),
        "PASS" if ok else "FAIL",
    ))
    all_errors.extend(errs)

    # 5. TruffleHog Custom
    th_cu = parse_trufflehog_report(reports_dir / "trufflehog-custom.json", "Final-app TruffleHog custom")
    ok, errs = _evaluate_trufflehog("custom", th_cu, expected["trufflehog"]["custom"])
    rows.append((
        "TruffleHog custom",
        f"<= {expected['trufflehog']['custom']['max_count']} findings",
        str(th_cu["count"]),
        "PASS" if ok else "FAIL",
    ))
    all_errors.extend(errs)

    # 6. OWASP ZAP
    zap = parse_zap_report(reports_dir / "zap-report.json", "Final-app OWASP ZAP")
    ok, errs = _evaluate_zap(zap, expected["zap"])
    zap_actual = (
        f"High: {zap['high']}, Medium: {zap['medium']}, "
        f"Low: {zap['low']}, Info: {zap['informational']}"
    )
    rows.append((
        "OWASP ZAP",
        "0 High / 0 Medium / 0 Low",
        zap_actual,
        "PASS" if ok else "FAIL",
    ))
    all_errors.extend(errs)

    passed = len(all_errors) == 0
    lines = [
        "## LoanTracker Final-app Security Gate Summary",
        "",
        "| Security tool | Policy | Actual | Gate |",
        "|---|---|---|---|",
    ]
    for tool, expected_val, actual_val, status in rows:
        lines.append(f"| {tool} | {expected_val} | {actual_val} | {status} |")
    lines.append("")
    if passed:
        lines.append("**Overall Security Gate: PASS**")
    else:
        lines.append("**Overall Security Gate: FAIL**")
        lines.append("")
        lines.append("### Gate Failure Details")
        for err in all_errors:
            lines.append(f"- {err}")

    return passed, "\n".join(lines) + "\n", all_errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Validate Final-app security scan reports.")
    parser.add_argument("--expected", type=Path, default=Path("ci/expected.json"))
    parser.add_argument("--reports-dir", type=Path, default=Path("reports-ci/final"))
    parser.add_argument("--summary-file", type=Path, default=None)
    args = parser.parse_args(argv)

    try:
        passed, summary, _errors = evaluate_all(args.expected, args.reports_dir)
    except ReportError as exc:
        err_msg = (
            "## LoanTracker Final-app Security Gate Summary\n\n"
            f"**Overall Security Gate: FAIL**\n\n- {exc}\n"
        )
        print(err_msg, file=sys.stderr)
        if args.summary_file:
            args.summary_file.parent.mkdir(parents=True, exist_ok=True)
            with args.summary_file.open("a", encoding="utf-8") as fh:
                fh.write(err_msg)
        return 1

    print(summary)
    if args.summary_file:
        args.summary_file.parent.mkdir(parents=True, exist_ok=True)
        with args.summary_file.open("a", encoding="utf-8") as fh:
            fh.write(summary)

    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
