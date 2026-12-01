#!/usr/bin/env python3
"""Security report parser, comparator, and final gate for LoanTracker CI."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any


class ReportError(Exception):
    """Raised when a required security report is missing or malformed."""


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
    """Parse a Semgrep JSON report and return safe finding metadata."""
    data = load_json_file(path, label)
    if not isinstance(data, dict) or not isinstance(data.get("results"), list):
        raise ReportError(f"Invalid Semgrep JSON structure in {label} report: {path}")

    results = data["results"]
    rules: list[str] = []
    paths: list[str] = []
    for item in results:
        if not isinstance(item, dict):
            raise ReportError(f"Invalid Semgrep result entry in {label} report: {path}")
        check_id = item.get("check_id")
        file_path = item.get("path")
        if check_id:
            rules.append(str(check_id))
        if file_path:
            paths.append(str(file_path).replace("\\", "/"))

    return {
        "count": len(results),
        "rules": rules,
        "paths": paths,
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
    custom_names: list[str] = []
    paths: list[str] = []

    for item in findings:
        detector = item.get("DetectorName")
        if detector:
            detectors.append(str(detector))
        extra = item.get("ExtraData")
        if isinstance(extra, dict) and extra.get("name"):
            custom_names.append(str(extra["name"]))
        fs_data = (
            item.get("SourceMetadata", {})
            .get("Data", {})
            .get("Filesystem", {})
        )
        if isinstance(fs_data, dict) and fs_data.get("file"):
            paths.append(str(fs_data["file"]).replace("\\", "/"))

    return {
        "count": len(findings),
        "detectors": detectors,
        "custom_names": custom_names,
        "paths": paths,
    }


def parse_zap_report(path: Path, label: str) -> dict[str, Any]:
    """Parse an OWASP ZAP JSON report (-J output) and count alerts by riskcode."""
    data = load_json_file(path, label)
    if not isinstance(data, dict):
        raise ReportError(f"Invalid ZAP JSON structure in {label} report: {path}")

    alerts: list[dict[str, Any]] = []
    if isinstance(data.get("site"), list):
        for site in data["site"]:
            if not isinstance(site, dict):
                raise ReportError(f"Invalid site object in {label} report: {path}")
            site_alerts = site.get("alerts", [])
            if not isinstance(site_alerts, list):
                raise ReportError(f"Invalid alerts list in {label} report: {path}")
            alerts.extend(site_alerts)
    elif isinstance(data.get("alerts"), list):
        alerts.extend(data["alerts"])
    else:
        raise ReportError(f"Missing 'site' or 'alerts' key in {label} report: {path}")

    counts = {"high": 0, "medium": 0, "low": 0, "informational": 0}
    risk_map = {"3": "high", "2": "medium", "1": "low", "0": "informational"}
    alert_names: list[str] = []

    for alert in alerts:
        if not isinstance(alert, dict):
            raise ReportError(f"Invalid alert entry in {label} report: {path}")
        code = str(alert.get("riskcode", "")).strip()
        bucket = risk_map.get(code)
        if bucket is None:
            raise ReportError(
                f"Unknown riskcode '{code}' in {label} report: {path}"
            )
        counts[bucket] += 1
        name = alert.get("alert") or alert.get("name")
        if name:
            alert_names.append(str(name))

    total = sum(counts.values())
    return {
        **counts,
        "total": total,
        "non_info": counts["high"] + counts["medium"] + counts["low"],
        "alerts": alert_names,
    }


def _check_expected_items(
    actual_values: list[str],
    expected_values: list[str],
    kind: str,
    context: str,
    errors: list[str],
) -> None:
    """Verify every expected rule, detector, or path appears in actual findings."""
    actual_set = set(actual_values)
    for expected in expected_values:
        if expected not in actual_set:
            errors.append(f"{context}: expected {kind} '{expected}' not found")


def _evaluate_semgrep_pair(
    name: str,
    initial_data: dict[str, Any],
    final_data: dict[str, Any],
    initial_cfg: dict[str, Any],
    final_cfg: dict[str, Any],
) -> tuple[bool, list[str]]:
    errors: list[str] = []

    exp_init = initial_cfg["exact_count"]
    if initial_data["count"] != exp_init:
        errors.append(
            f"Semgrep {name} (Initial-app): expected {exp_init} findings, got {initial_data['count']}"
        )
    _check_expected_items(
        initial_data["rules"],
        initial_cfg.get("expected_rules", []),
        "rule",
        f"Semgrep {name} (Initial-app)",
        errors,
    )
    _check_expected_items(
        initial_data["paths"],
        initial_cfg.get("expected_paths", []),
        "path",
        f"Semgrep {name} (Initial-app)",
        errors,
    )

    max_final = final_cfg["max_count"]
    if final_data["count"] > max_final:
        errors.append(
            f"Semgrep {name} (Final-app): expected <= {max_final} findings, got {final_data['count']}"
        )

    return (len(errors) == 0), errors


def _evaluate_trufflehog_pair(
    name: str,
    initial_data: dict[str, Any],
    final_data: dict[str, Any],
    initial_cfg: dict[str, Any],
    final_cfg: dict[str, Any],
) -> tuple[bool, list[str]]:
    errors: list[str] = []

    exp_init = initial_cfg["exact_count"]
    if initial_data["count"] != exp_init:
        errors.append(
            f"TruffleHog {name} (Initial-app): expected {exp_init} findings, got {initial_data['count']}"
        )
    _check_expected_items(
        initial_data["detectors"],
        initial_cfg.get("expected_detectors", []),
        "detector",
        f"TruffleHog {name} (Initial-app)",
        errors,
    )
    _check_expected_items(
        initial_data["paths"],
        initial_cfg.get("expected_paths", []),
        "path",
        f"TruffleHog {name} (Initial-app)",
        errors,
    )

    min_custom = initial_cfg.get("min_custom_count")
    if min_custom is not None:
        custom_hits = sum(1 for d in initial_data["detectors"] if d == "CustomRegex")
        if custom_hits < min_custom:
            errors.append(
                f"TruffleHog {name} (Initial-app): expected >= {min_custom} CustomRegex findings, got {custom_hits}"
            )

    max_final = final_cfg["max_count"]
    if final_data["count"] > max_final:
        errors.append(
            f"TruffleHog {name} (Final-app): expected <= {max_final} findings, got {final_data['count']}"
        )

    return (len(errors) == 0), errors


def _evaluate_zap(
    initial_data: dict[str, Any],
    final_data: dict[str, Any],
    initial_cfg: dict[str, Any],
    final_cfg: dict[str, Any],
) -> tuple[bool, list[str]]:
    errors: list[str] = []

    min_total = initial_cfg.get("min_total_alerts", 1)
    if initial_data["total"] < min_total:
        errors.append(
            f"OWASP ZAP (Initial-app): expected >= {min_total} total alerts, got {initial_data['total']}"
        )

    min_non_info = initial_cfg.get("min_non_info_alerts", 0)
    if initial_data["non_info"] < min_non_info:
        errors.append(
            f"OWASP ZAP (Initial-app): expected >= {min_non_info} Low/Medium/High alerts, got {initial_data['non_info']}"
        )

    for level, key in [("High", "max_high"), ("Medium", "max_medium"), ("Low", "max_low")]:
        limit = final_cfg.get(key, 0)
        actual = final_data[level.lower()]
        if actual > limit:
            errors.append(
                f"OWASP ZAP (Final-app): {level} alerts {actual} exceed policy limit {limit}"
            )

    allow_info = final_cfg.get("allow_informational", True)
    max_info = final_cfg.get("max_informational")
    if not allow_info and final_data["informational"] > 0:
        errors.append(
            f"OWASP ZAP (Final-app): Informational alerts {final_data['informational']} not allowed"
        )
    elif max_info is not None and final_data["informational"] > max_info:
        errors.append(
            f"OWASP ZAP (Final-app): Informational alerts {final_data['informational']} exceed limit {max_info}"
        )

    return (len(errors) == 0), errors


def _format_zap_counts(data: dict[str, Any]) -> str:
    return (
        f"High: {data['high']}, Medium: {data['medium']}, "
        f"Low: {data['low']}, Info: {data['informational']}"
    )


def evaluate_all(expected_path: Path, reports_dir: Path) -> tuple[bool, str, list[str]]:
    """Run all report validations and return (passed, markdown_summary, errors)."""
    expected = load_json_file(expected_path, "expected config")
    if not isinstance(expected, dict):
        raise ReportError(f"Expected config must be a JSON object: {expected_path}")

    init_dir = reports_dir / "initial"
    final_dir = reports_dir / "final"

    rows: list[tuple[str, str, str, str]] = []
    all_errors: list[str] = []

    # 1. Semgrep Registry
    sg_init_reg = parse_semgrep_report(init_dir / "semgrep-builtin.json", "Initial Semgrep registry")
    sg_fin_reg = parse_semgrep_report(final_dir / "semgrep-builtin.json", "Final Semgrep registry")
    ok, errs = _evaluate_semgrep_pair(
        "registry",
        sg_init_reg,
        sg_fin_reg,
        expected["semgrep"]["initial"]["registry"],
        expected["semgrep"]["final"]["registry"],
    )
    rows.append(("Semgrep registry", str(sg_init_reg["count"]), str(sg_fin_reg["count"]), "PASS" if ok else "FAIL"))
    all_errors.extend(errs)

    # 2. Semgrep Custom
    sg_init_cust = parse_semgrep_report(init_dir / "semgrep-custom.json", "Initial Semgrep custom")
    sg_fin_cust = parse_semgrep_report(final_dir / "semgrep-custom.json", "Final Semgrep custom")
    ok, errs = _evaluate_semgrep_pair(
        "custom",
        sg_init_cust,
        sg_fin_cust,
        expected["semgrep"]["initial"]["custom"],
        expected["semgrep"]["final"]["custom"],
    )
    rows.append(("Semgrep custom", str(sg_init_cust["count"]), str(sg_fin_cust["count"]), "PASS" if ok else "FAIL"))
    all_errors.extend(errs)

    # 3. Semgrep Optional IDOR (if enabled)
    init_idor_cfg = expected["semgrep"]["initial"].get("optional_idor", {})
    final_idor_cfg = expected["semgrep"]["final"].get("optional_idor", {})
    if init_idor_cfg.get("enabled", False) or final_idor_cfg.get("enabled", False):
        sg_init_idor = parse_semgrep_report(
            init_dir / "semgrep-optional-idor.json", "Initial Semgrep optional IDOR"
        )
        sg_fin_idor = parse_semgrep_report(
            final_dir / "semgrep-optional-idor.json", "Final Semgrep optional IDOR"
        )
        ok, errs = _evaluate_semgrep_pair(
            "optional_idor", sg_init_idor, sg_fin_idor, init_idor_cfg, final_idor_cfg
        )
        rows.append((
            "Semgrep optional IDOR",
            str(sg_init_idor["count"]),
            str(sg_fin_idor["count"]),
            "PASS" if ok else "FAIL",
        ))
        all_errors.extend(errs)

    # 4. TruffleHog Built-in
    th_init_bi = parse_trufflehog_report(init_dir / "trufflehog-builtin.json", "Initial TruffleHog built-in")
    th_fin_bi = parse_trufflehog_report(final_dir / "trufflehog-builtin.json", "Final TruffleHog built-in")
    ok, errs = _evaluate_trufflehog_pair(
        "built-in",
        th_init_bi,
        th_fin_bi,
        expected["trufflehog"]["initial"]["builtin"],
        expected["trufflehog"]["final"]["builtin"],
    )
    rows.append(("TruffleHog built-in", str(th_init_bi["count"]), str(th_fin_bi["count"]), "PASS" if ok else "FAIL"))
    all_errors.extend(errs)

    # 5. TruffleHog Custom
    th_init_cu = parse_trufflehog_report(init_dir / "trufflehog-custom.json", "Initial TruffleHog custom")
    th_fin_cu = parse_trufflehog_report(final_dir / "trufflehog-custom.json", "Final TruffleHog custom")
    ok, errs = _evaluate_trufflehog_pair(
        "custom",
        th_init_cu,
        th_fin_cu,
        expected["trufflehog"]["initial"]["custom"],
        expected["trufflehog"]["final"]["custom"],
    )
    rows.append(("TruffleHog custom", str(th_init_cu["count"]), str(th_fin_cu["count"]), "PASS" if ok else "FAIL"))
    all_errors.extend(errs)

    # 6. OWASP ZAP
    zap_init = parse_zap_report(init_dir / "zap-report.json", "Initial OWASP ZAP")
    zap_fin = parse_zap_report(final_dir / "zap-report.json", "Final OWASP ZAP")
    ok, errs = _evaluate_zap(zap_init, zap_fin, expected["zap"]["initial"], expected["zap"]["final"])
    rows.append(("OWASP ZAP", _format_zap_counts(zap_init), _format_zap_counts(zap_fin), "PASS" if ok else "FAIL"))
    all_errors.extend(errs)

    passed = len(all_errors) == 0
    lines = [
        "## LoanTracker DevSecOps Security Gate Summary",
        "",
        "| Security tool | Initial-app | Final-app | Gate |",
        "|---|---|---|---|",
    ]
    for tool, init_val, final_val, status in rows:
        lines.append(f"| {tool} | {init_val} | {final_val} | {status} |")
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
    parser = argparse.ArgumentParser(description="Validate LoanTracker security scan reports.")
    parser.add_argument("--expected", type=Path, default=Path("ci/expected.json"))
    parser.add_argument("--reports-dir", type=Path, default=Path("ci-reports"))
    parser.add_argument("--summary-file", type=Path, default=None)
    args = parser.parse_args(argv)

    try:
        passed, summary, _errors = evaluate_all(args.expected, args.reports_dir)
    except ReportError as exc:
        err_msg = (
            "## LoanTracker DevSecOps Security Gate Summary\n\n"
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
