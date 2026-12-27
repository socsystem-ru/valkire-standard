#!/usr/bin/env python3
"""valkire2vex.py v1.2.0 — VALKIRE result (valkire.result.v1) -> OpenVEX v0.2.0 / CycloneDX 1.5 VEX.

Zero external dependencies (Python 3.10+ stdlib only).
License: Apache-2.0 (Copyright 2026 SOCSystem, https://socsystem.ru).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

CONVERTER_VERSION = "1.3.1"
OPENVEX_CONTEXT = "https://openvex.dev/ns/v0.2.0"
UUID_NAMESPACE = uuid.UUID("6ba7b811-9dad-11d1-80b4-00c04fd430c8")  # NAMESPACE_URL

# verdict -> (openvex_status, openvex_justification, cdx_state, cdx_justification)
VERDICT_MAP: dict[str, tuple[str, str | None, str, str | None]] = {
    "confirmed_direct_exploitable": (
        "affected",
        None,
        "exploitable",
        None,
    ),
    "confirmed_vulnerable_config_conditional": (
        "affected",
        None,
        "exploitable",
        None,
    ),
    "fixed_by_backport": (
        "fixed",
        None,
        "resolved",
        None,
    ),
    "not_affected": (
        "not_affected",
        "vulnerable_code_not_present",
        "not_affected",
        "code_not_present",
    ),
    "component_not_present": (
        "not_affected",
        "component_not_present",
        "not_affected",
        "code_not_present",
    ),
    "blocked_by_control": (
        "not_affected",
        "inline_mitigations_already_exist",
        "not_affected",
        "protected_by_mitigating_control",
    ),
    "manual_review": (
        "under_investigation",
        None,
        "in_triage",
        None,
    ),
    "insufficient_data": (
        "under_investigation",
        None,
        "in_triage",
        None,
    ),
}

# Alias for backwards compatibility with v1.1 callers
MAP = VERDICT_MAP

RULE_ID_RE = re.compile(r"^VLK-[A-Z0-9-]{4,48}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
ALLOWED_MODES = {
    "safe_check_and_vex",
    "safe_check_only",
    "whitebox_vex_only",
    "manual_review_only",
}
ALLOWED_RESULT_FIELDS = {
    "rule_id",
    "rule_sha3_256",
    "verdict",
    "product_purl",
    "target",
    "mode",
    "preconditions",
    "controls",
    "installed_version",
    "evidence_sha3_256",
    "fixtures_ok",
    "checked_at",
}


class ValidationError(ValueError):
    """Raised when valkire.result.v1 input violates schema or contract."""


def _parse_iso_datetime(value: str, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"{field_name} must be a non-empty RFC 3339 datetime string")
    raw = value.strip()
    norm = raw[:-1] + "+00:00" if raw.endswith("Z") else raw
    try:
        dt = datetime.fromisoformat(norm)
    except ValueError as exc:
        raise ValidationError(f"{field_name} is not a valid RFC 3339 datetime: {raw!r}") from exc
    if dt.tzinfo is None:
        raise ValidationError(f"{field_name} must include a timezone offset or 'Z': {raw!r}")
    return raw


def validate_result(r: Any) -> None:
    if not isinstance(r, dict):
        raise ValidationError("result entry must be a JSON object")

    unknown = set(r.keys()) - ALLOWED_RESULT_FIELDS
    if unknown:
        raise ValidationError(f"unknown fields in result (additionalProperties=false): {sorted(unknown)}")

    for k in ("rule_id", "verdict", "product_purl", "checked_at"):
        if not r.get(k):
            raise ValidationError(f"result missing required field '{k}'")

    rule_id = r["rule_id"]
    if not isinstance(rule_id, str) or not RULE_ID_RE.match(rule_id):
        raise ValidationError(f"bad rule_id '{rule_id}': must match ^VLK-[A-Z0-9-]{{4,48}}$")

    verdict = r["verdict"]
    if verdict not in VERDICT_MAP:
        raise ValidationError(f"unknown verdict '{verdict}': allowed={sorted(VERDICT_MAP)}")

    purl = r["product_purl"]
    if not isinstance(purl, str) or not purl.startswith("pkg:") or len(purl) < 6:
        raise ValidationError(f"product_purl must be a valid Package URL starting with 'pkg:': {purl!r}")

    _parse_iso_datetime(r["checked_at"], "checked_at")

    if r.get("rule_sha3_256") is not None:
        if not isinstance(r["rule_sha3_256"], str) or not SHA256_RE.match(r["rule_sha3_256"]):
            raise ValidationError("bad rule_sha3_256: expected 64 lowercase hex chars")

    if r.get("evidence_sha3_256") is not None:
        if not isinstance(r["evidence_sha3_256"], str) or not SHA256_RE.match(r["evidence_sha3_256"]):
            raise ValidationError("bad evidence_sha3_256: expected 64 lowercase hex chars")

    if r.get("mode") is not None and r["mode"] not in ALLOWED_MODES:
        raise ValidationError(f"invalid mode '{r['mode']}': allowed={sorted(ALLOWED_MODES)}")

    if r.get("fixtures_ok") is not None and not isinstance(r["fixtures_ok"], bool):
        raise ValidationError("fixtures_ok must be a boolean")

    if verdict == "confirmed_vulnerable_config_conditional":
        pre = r.get("preconditions")
        if not isinstance(pre, list) or not pre or not all(isinstance(x, str) and x.strip() for x in pre):
            raise ValidationError("confirmed_vulnerable_config_conditional requires non-empty preconditions[]")

    if verdict == "blocked_by_control":
        ctrls = r.get("controls")
        if not isinstance(ctrls, list) or not ctrls or not all(isinstance(x, str) and x.strip() for x in ctrls):
            raise ValidationError("blocked_by_control requires non-empty controls[]")


def _resolve_mapping(verdict: str, backport_as: str) -> tuple[str, str | None, str, str | None]:
    if verdict == "fixed_by_backport" and backport_as == "not_affected":
        return (
            "not_affected",
            "vulnerable_code_not_present",
            "not_affected",
            "code_not_present",
        )
    return VERDICT_MAP[verdict]


def primary_id(rule: dict[str, Any]) -> str:
    ids = rule.get("identifiers") or {}
    cves = [str(c).strip() for c in (ids.get("cve_ids") or []) if str(c).strip()]
    if cves:
        return cves[0]
    bdu = str(ids.get("bdu_id", "")).strip()
    if bdu:
        return bdu
    return str(rule.get("rule_id", "UNKNOWN"))


def get_rule(rules: dict[str, dict[str, Any]], rid: str) -> dict[str, Any]:
    if rid not in rules:
        raise ValidationError(f"rule not found in loaded rules: '{rid}'")
    return rules[rid]


def to_openvex(
    results: list[dict[str, Any]],
    rules: dict[str, dict[str, Any]],
    author: str,
    *,
    ts: str | None = None,
    backport_as: str = "fixed",
) -> dict[str, Any]:
    if backport_as not in ("fixed", "not_affected"):
        raise ValidationError(f"invalid backport_as '{backport_as}'")
    doc_ts = ts or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    _parse_iso_datetime(doc_ts, "timestamp")

    stmts: list[dict[str, Any]] = []
    for r in results:
        validate_result(r)
        rule = get_rule(rules, r["rule_id"])
        status, just, _, _ = _resolve_mapping(r["verdict"], backport_as)

        ids = rule.get("identifiers") or {}
        name = primary_id(rule)
        raw_aliases = list(ids.get("cve_ids") or []) + ([ids.get("bdu_id")] if ids.get("bdu_id") else [])
        aliases: list[str] = []
        for a in raw_aliases:
            s_a = str(a).strip()
            if s_a and s_a != name and s_a not in aliases:
                aliases.append(s_a)

        vuln: dict[str, Any] = {"name": name}
        if aliases:
            vuln["aliases"] = aliases

        purl = r["product_purl"]
        stmt: dict[str, Any] = {
            "vulnerability": vuln,
            "products": [{"@id": purl, "identifiers": {"purl": purl}}],
            "status": status,
            "timestamp": r["checked_at"],
        }
        if just:
            stmt["justification"] = just

        notes = [f"valkire_rule={r['rule_id']}", f"verdict={r['verdict']}"]
        if r.get("preconditions"):
            notes.append("preconditions=" + "; ".join(r["preconditions"]))
        if r.get("rule_sha3_256"):
            notes.append("rule_sha3_256=" + r["rule_sha3_256"])
        if r.get("installed_version"):
            notes.append("installed_version=" + str(r["installed_version"]))
        if r.get("evidence_sha3_256"):
            notes.append("evidence_sha3_256=" + r["evidence_sha3_256"])
        stmt["status_notes"] = " | ".join(notes)

        if status == "affected":
            remediation = (rule.get("retest_2mr") or {}).get("recommended_remediation")
            stmt["action_statement"] = (
                str(remediation).strip()
                if remediation
                else f"Apply vendor fix; see VALKIRE rule {r['rule_id']}"
            )
            stmt["action_statement_timestamp"] = r["checked_at"]

        if r["verdict"] == "blocked_by_control":
            stmt["impact_statement"] = "Verified mitigating controls: " + ", ".join(r["controls"])
        elif r["verdict"] == "fixed_by_backport" and backport_as == "not_affected":
            ver = r.get("installed_version") or "backport"
            stmt["impact_statement"] = f"Distro backport patch verified ({ver}) via VALKIRE rule {r['rule_id']}"

        stmts.append(stmt)

    doc: dict[str, Any] = {
        "@context": OPENVEX_CONTEXT,
        "author": author,
        "role": "Security validation tool",
        "timestamp": doc_ts,
        "version": 1,
        "tooling": f"VALKIRE valkire2vex/{CONVERTER_VERSION}",
        "statements": stmts,
    }
    digest = hashlib.sha3_256(json.dumps(doc, sort_keys=True, ensure_ascii=False).encode("utf-8")).hexdigest()
    doc["@id"] = f"https://socsystem.ru/vex/{digest[:32]}"
    return doc


def to_cdx(
    results: list[dict[str, Any]],
    rules: dict[str, dict[str, Any]],
    *,
    ts: str | None = None,
    backport_as: str = "fixed",
) -> dict[str, Any]:
    if backport_as not in ("fixed", "not_affected"):
        raise ValidationError(f"invalid backport_as '{backport_as}'")
    doc_ts = ts or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    _parse_iso_datetime(doc_ts, "timestamp")

    vulns: list[dict[str, Any]] = []
    for r in results:
        validate_result(r)
        rule = get_rule(rules, r["rule_id"])
        _, _, state, just = _resolve_mapping(r["verdict"], backport_as)

        detail_parts = [f"valkire_rule={r['rule_id']}", f"verdict={r['verdict']}"]
        if r.get("rule_sha3_256"):
            detail_parts.append(f"rule_sha3_256={r['rule_sha3_256']}")
        if r.get("installed_version"):
            detail_parts.append(f"installed_version={r['installed_version']}")
        if r.get("controls"):
            detail_parts.append("controls=" + ", ".join(r["controls"]))
        if r.get("preconditions"):
            detail_parts.append("preconditions=" + "; ".join(r["preconditions"]))
        if r.get("evidence_sha3_256"):
            detail_parts.append(f"evidence_sha3_256={r['evidence_sha3_256']}")

        analysis: dict[str, Any] = {
            "state": state,
            "detail": " | ".join(detail_parts),
            "firstIssued": r["checked_at"],
            "lastUpdated": r["checked_at"],
        }
        if just:
            analysis["justification"] = just

        name = primary_id(rule)
        entry: dict[str, Any] = {
            "id": name,
            "source": {"name": "NVD" if name.startswith("CVE-") else "FSTEC BDU"},
            "analysis": analysis,
            "affects": [{"ref": r["product_purl"]}],
        }
        if state == "exploitable":
            remediation = (rule.get("retest_2mr") or {}).get("recommended_remediation")
            if remediation:
                entry["recommendation"] = str(remediation).strip()

        vulns.append(entry)

    body_for_uuid = json.dumps({"timestamp": doc_ts, "vulnerabilities": vulns}, sort_keys=True, ensure_ascii=False)
    serial = f"urn:uuid:{uuid.uuid5(UUID_NAMESPACE, body_for_uuid)}"

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": serial,
        "version": 1,
        "metadata": {
            "timestamp": doc_ts,
            "tools": [
                {
                    "vendor": "SOCSystem",
                    "name": "valkire2vex",
                    "version": CONVERTER_VERSION,
                }
            ],
        },
        "vulnerabilities": vulns,
    }


def extract_results(doc: Any) -> list[dict[str, Any]]:
    if isinstance(doc, list):
        return doc
    if not isinstance(doc, dict):
        raise ValidationError("results document must be a JSON object or array")
    if doc.get("schema_version") != "valkire.result.v1":
        raise ValidationError("schema_version must be 'valkire.result.v1'")
    res = doc.get("results")
    if not isinstance(res, list):
        raise ValidationError("results field must be a JSON array")
    return res


def load_rules(rule_paths: list[str]) -> dict[str, dict[str, Any]]:
    rules: dict[str, dict[str, Any]] = {}
    files: list[Path] = []
    for raw in rule_paths:
        p = Path(raw)
        if p.is_dir():
            files.extend(sorted(p.glob("*.valkire.json")))
        elif p.is_file():
            files.append(p)
        else:
            raise ValidationError(f"rule path not found: {raw}")
    for fp in files:
        data = json.loads(fp.read_text(encoding="utf-8"))
        rid = data.get("rule_id")
        if not rid:
            raise ValidationError(f"rule file missing rule_id: {fp}")
        rules[str(rid)] = data
    return rules


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="Convert VALKIRE results (valkire.result.v1) to OpenVEX v0.2.0 or CycloneDX 1.5 VEX."
    )
    ap.add_argument("--results", required=True, help="Path to valkire.result.v1 JSON file")
    ap.add_argument("--rules", nargs="+", default=None, help="Path(s) to .valkire.json files or directories (required unless --check-only)")
    ap.add_argument("--check-only", action="store_true", help="Validate valkire.result.v1 contract only and exit 0/1")
    ap.add_argument("--format", choices=["openvex", "cyclonedx"], default="openvex")
    ap.add_argument(
        "--backport-as",
        choices=["fixed", "not_affected"],
        default="fixed",
        help="OpenVEX/CycloneDX mapping for fixed_by_backport (default: fixed)",
    )
    ap.add_argument("--author", default="SOCSystem VALKIRE")
    ap.add_argument("--timestamp", default=None, help="Override document RFC 3339 timestamp (for deterministic builds)")
    ap.add_argument("-o", "--out", default="-", help="Output file path (default: stdout)")
    a = ap.parse_args(argv)

    try:
        raw_results = json.loads(Path(a.results).read_text(encoding="utf-8"))
        results = extract_results(raw_results)
        for r in results:
            validate_result(r)
        if a.check_only:
            sys.stdout.write(f"OK [valkire.result.v1]: {len(results)} result(s)\n")
            return 0
        if not a.rules:
            raise ValidationError("--rules is required unless --check-only is specified")
        rules = load_rules(a.rules)
        if a.format == "openvex":
            doc = to_openvex(results, rules, a.author, ts=a.timestamp, backport_as=a.backport_as)
        else:
            doc = to_cdx(results, rules, ts=a.timestamp, backport_as=a.backport_as)
    except (ValidationError, OSError, json.JSONDecodeError) as exc:
        sys.stderr.write(f"ERROR: {exc}\n")
        return 1

    out_text = json.dumps(doc, indent=2, ensure_ascii=False) + "\n"
    if a.out == "-":
        sys.stdout.write(out_text)
    else:
        Path(a.out).write_text(out_text, encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
