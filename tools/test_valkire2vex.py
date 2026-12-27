#!/usr/bin/env python3
"""Unit, negative/mutation, schema-contract, and CLI tests for tools/valkire2vex.py."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

TOOLS_DIR = Path(__file__).resolve().parent
REPO_ROOT = TOOLS_DIR.parent
sys.path.insert(0, str(TOOLS_DIR))

import valkire2vex as v2v  # noqa: E402

OPENVEX_ALLOWED_STATUSES = {"not_affected", "affected", "fixed", "under_investigation"}
OPENVEX_ALLOWED_JUSTIFICATIONS = {
    "component_not_present",
    "vulnerable_code_not_present",
    "vulnerable_code_not_in_execute_path",
    "vulnerable_code_cannot_be_controlled_by_adversary",
    "inline_mitigations_already_exist",
}
CDX_ALLOWED_STATES = {
    "resolved",
    "resolved_with_pedigree",
    "exploitable",
    "in_triage",
    "false_positive",
    "not_affected",
}
CDX_ALLOWED_JUSTIFICATIONS = {
    "code_not_present",
    "code_not_reachable",
    "requires_configuration",
    "requires_dependency",
    "requires_environment",
    "protected_by_compiler",
    "protected_at_runtime",
    "protected_at_perimeter",
    "protected_by_mitigating_control",
}


def _sample_rule(rule_id: str = "VLK-BDU-2024-04914", cve: str | None = "CVE-2024-6387") -> dict:
    return {
        "schema_version": "valkire.rule.v1",
        "rule_id": rule_id,
        "identifiers": {
            "bdu_id": "BDU:2024-04914",
            "cve_ids": [cve] if cve else [],
        },
        "retest_2mr": {
            "recommended_remediation": "Upgrade openssh-server to 1:9.2p1-2+deb12u3 or later.",
        },
    }


def _base_result(verdict: str, **extra) -> dict:
    row = {
        "rule_id": "VLK-BDU-2024-04914",
        "verdict": verdict,
        "product_purl": "pkg:deb/debian/openssh-server@1%3A9.2p1-2+deb12u3?arch=amd64",
        "checked_at": "2026-12-17T06:00:00Z",
        "evidence_sha3_256": "a" * 64,
    }
    if verdict == "confirmed_vulnerable_config_conditional":
        row["preconditions"] = ["LoginGraceTime != 0"]
    if verdict == "blocked_by_control":
        row["controls"] = ["WAF-Rule-942100", "mTLS"]
    if verdict == "fixed_by_backport":
        row["installed_version"] = "1:9.2p1-2+deb12u3"
    row.update(extra)
    return row


class TestValkire2VexPositive(unittest.TestCase):
    def setUp(self) -> None:
        self.rules = {"VLK-BDU-2024-04914": _sample_rule()}

    def test_all_seven_verdicts_openvex_contract(self) -> None:
        for verdict, (exp_status, exp_just, _, _) in v2v.VERDICT_MAP.items():
            with self.subTest(verdict=verdict):
                doc = v2v.to_openvex(
                    [_base_result(verdict)],
                    self.rules,
                    "SOCSystem VALKIRE",
                    ts="2026-12-17T06:30:00Z",
                )
                for req in ("@context", "@id", "author", "timestamp", "version", "statements"):
                    self.assertIn(req, doc)
                self.assertEqual(doc["@context"], "https://openvex.dev/ns/v0.2.0")
                self.assertEqual(doc["version"], 1)
                self.assertEqual(len(doc["statements"]), 1)

                st = doc["statements"][0]
                self.assertEqual(st["status"], exp_status)
                self.assertIn(st["status"], OPENVEX_ALLOWED_STATUSES)
                self.assertEqual(st.get("justification"), exp_just)
                if exp_just:
                    self.assertIn(exp_just, OPENVEX_ALLOWED_JUSTIFICATIONS)

                self.assertEqual(st["vulnerability"]["name"], "CVE-2024-6387")
                self.assertIn("BDU:2024-04914", st["vulnerability"]["aliases"])
                prod = st["products"][0]
                self.assertEqual(prod["@id"], prod["identifiers"]["purl"])

                if exp_status == "affected":
                    self.assertIn("action_statement", st)
                    self.assertIn("action_statement_timestamp", st)
                if verdict == "blocked_by_control":
                    self.assertIn("impact_statement", st)
                    self.assertIn("WAF-Rule-942100", st["impact_statement"])
                if verdict == "fixed_by_backport":
                    self.assertIn("installed_version=1:9.2p1-2+deb12u3", st["status_notes"])

    def test_all_seven_verdicts_cyclonedx_contract(self) -> None:
        for verdict, (_, _, exp_state, exp_just) in v2v.VERDICT_MAP.items():
            with self.subTest(verdict=verdict):
                doc = v2v.to_cdx(
                    [_base_result(verdict)],
                    self.rules,
                    ts="2026-12-17T06:30:00Z",
                )
                self.assertEqual(doc["bomFormat"], "CycloneDX")
                self.assertEqual(doc["specVersion"], "1.5")
                self.assertTrue(doc["serialNumber"].startswith("urn:uuid:"))
                self.assertEqual(doc["version"], 1)
                self.assertIn("metadata", doc)
                self.assertEqual(len(doc["vulnerabilities"]), 1)

                v = doc["vulnerabilities"][0]
                self.assertEqual(v["id"], "CVE-2024-6387")
                self.assertEqual(v["source"]["name"], "NVD")
                self.assertEqual(v["analysis"]["state"], exp_state)
                self.assertIn(exp_state, CDX_ALLOWED_STATES)
                self.assertEqual(v["analysis"].get("justification"), exp_just)
                if exp_just:
                    self.assertIn(exp_just, CDX_ALLOWED_JUSTIFICATIONS)
                if exp_state == "exploitable":
                    self.assertIn("recommendation", v)
                if verdict == "blocked_by_control":
                    self.assertIn("controls=WAF-Rule-942100", v["analysis"]["detail"])

    def test_backport_as_not_affected_override(self) -> None:
        r = _base_result("fixed_by_backport")
        ov = v2v.to_openvex([r], self.rules, "SOCSystem", ts="2026-12-17T06:30:00Z", backport_as="not_affected")
        st = ov["statements"][0]
        self.assertEqual(st["status"], "not_affected")
        self.assertEqual(st["justification"], "vulnerable_code_not_present")
        self.assertIn("1:9.2p1-2+deb12u3", st["impact_statement"])

        cdx = v2v.to_cdx([r], self.rules, ts="2026-12-17T06:30:00Z", backport_as="not_affected")
        an = cdx["vulnerabilities"][0]["analysis"]
        self.assertEqual(an["state"], "not_affected")
        self.assertEqual(an["justification"], "code_not_present")

    def test_bdu_only_rule_without_cve(self) -> None:
        rules = {"VLK-CUSTOM-2026-01": _sample_rule("VLK-CUSTOM-2026-01", cve=None)}
        r = _base_result("not_affected", rule_id="VLK-CUSTOM-2026-01")
        ov = v2v.to_openvex([r], rules, "SOCSystem", ts="2026-12-17T06:30:00Z")
        self.assertEqual(ov["statements"][0]["vulnerability"]["name"], "BDU:2024-04914")
        self.assertNotIn("aliases", ov["statements"][0]["vulnerability"])

        cdx = v2v.to_cdx([r], rules, ts="2026-12-17T06:30:00Z")
        self.assertEqual(cdx["vulnerabilities"][0]["id"], "BDU:2024-04914")
        self.assertEqual(cdx["vulnerabilities"][0]["source"]["name"], "FSTEC BDU")

    def test_deterministic_ids_with_fixed_timestamp(self) -> None:
        r = [_base_result("fixed_by_backport")]
        ov1 = v2v.to_openvex(r, self.rules, "SOCSystem", ts="2026-12-17T06:30:00Z")
        ov2 = v2v.to_openvex(r, self.rules, "SOCSystem", ts="2026-12-17T06:30:00Z")
        self.assertEqual(ov1["@id"], ov2["@id"])

        c1 = v2v.to_cdx(r, self.rules, ts="2026-12-17T06:30:00Z")
        c2 = v2v.to_cdx(r, self.rules, ts="2026-12-17T06:30:00Z")
        self.assertEqual(c1["serialNumber"], c2["serialNumber"])


class TestValkire2VexNegative(unittest.TestCase):
    def setUp(self) -> None:
        self.rules = {"VLK-BDU-2024-04914": _sample_rule()}

    def test_rejects_unknown_verdict(self) -> None:
        with self.assertRaises(v2v.ValidationError):
            v2v.validate_result(_base_result("maybe_vulnerable"))

    def test_rejects_conditional_without_preconditions(self) -> None:
        r = _base_result("confirmed_vulnerable_config_conditional", preconditions=[])
        with self.assertRaises(v2v.ValidationError):
            v2v.validate_result(r)

    def test_rejects_blocked_without_controls(self) -> None:
        r = _base_result("blocked_by_control", controls=[])
        with self.assertRaises(v2v.ValidationError):
            v2v.validate_result(r)

    def test_rejects_invalid_purl(self) -> None:
        r = _base_result("not_affected", product_purl="openssh-server@9.2p1")
        with self.assertRaises(v2v.ValidationError):
            v2v.validate_result(r)

    def test_rejects_bad_rule_id(self) -> None:
        r = _base_result("not_affected", rule_id="BAD-ID-1")
        with self.assertRaises(v2v.ValidationError):
            v2v.validate_result(r)

    def test_rejects_bad_checked_at_format_or_missing_tz(self) -> None:
        for bad_ts in ("not-a-date", "2026-12-17T06:00:00"):
            with self.subTest(bad_ts=bad_ts):
                r = _base_result("not_affected", checked_at=bad_ts)
                with self.assertRaises(v2v.ValidationError):
                    v2v.validate_result(r)

    def test_rejects_bad_sha3_hashes(self) -> None:
        with self.assertRaises(v2v.ValidationError):
            v2v.validate_result(_base_result("not_affected", evidence_sha3_256="1234"))
        with self.assertRaises(v2v.ValidationError):
            v2v.validate_result(_base_result("not_affected", rule_sha3_256="G" * 64))

    def test_rejects_unknown_additional_field(self) -> None:
        r = _base_result("not_affected", unexpected_field="boom")
        with self.assertRaises(v2v.ValidationError):
            v2v.validate_result(r)

    def test_rejects_invalid_mode(self) -> None:
        r = _base_result("not_affected", mode="aggressive_exploit")
        with self.assertRaises(v2v.ValidationError):
            v2v.validate_result(r)

    def test_rejects_missing_rule_in_map(self) -> None:
        with self.assertRaises(v2v.ValidationError):
            v2v.to_openvex([_base_result("not_affected")], {}, "SOCSystem")

    def test_rejects_wrong_schema_version(self) -> None:
        with self.assertRaises(v2v.ValidationError):
            v2v.extract_results({"schema_version": "valkire.result.v99", "results": []})


class TestValkire2VexCLI(unittest.TestCase):
    def test_cli_end_to_end_on_canonical_repo_examples(self) -> None:
        res_file = REPO_ROOT / "examples" / "results" / "example.result.json"
        rules_dir = REPO_ROOT / "examples" / "rules"
        if not res_file.exists() or not rules_dir.exists():
            self.skipTest("canonical examples not present")

        with tempfile.TemporaryDirectory() as tmp:
            ov_out = Path(tmp) / "out.openvex.json"
            cdx_out = Path(tmp) / "out.cdx.json"

            p1 = subprocess.run(
                [
                    sys.executable,
                    str(TOOLS_DIR / "valkire2vex.py"),
                    "--results", str(res_file),
                    "--rules", str(rules_dir),
                    "--format", "openvex",
                    "--timestamp", "2026-12-17T06:30:00Z",
                    "-o", str(ov_out),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p1.returncode, 0, msg=p1.stderr)
            ov = json.loads(ov_out.read_text(encoding="utf-8"))
            self.assertEqual(ov["statements"][0]["status"], "fixed")
            self.assertEqual(ov["statements"][0]["vulnerability"]["name"], "CVE-2024-6387")

            p2 = subprocess.run(
                [
                    sys.executable,
                    str(TOOLS_DIR / "valkire2vex.py"),
                    "--results", str(res_file),
                    "--rules", str(rules_dir),
                    "--format", "cyclonedx",
                    "--timestamp", "2026-12-17T06:30:00Z",
                    "-o", str(cdx_out),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p2.returncode, 0, msg=p2.stderr)
            cdx = json.loads(cdx_out.read_text(encoding="utf-8"))
            self.assertEqual(cdx["vulnerabilities"][0]["analysis"]["state"], "resolved")

    def test_cli_returns_nonzero_on_invalid_input(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "bad.json"
            bad.write_text('{"schema_version": "wrong", "results": []}', encoding="utf-8")
            p = subprocess.run(
                [
                    sys.executable,
                    str(TOOLS_DIR / "valkire2vex.py"),
                    "--results", str(bad),
                    "--rules", str(REPO_ROOT / "examples" / "rules"),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(p.returncode, 0)
            self.assertIn("ERROR:", p.stderr)

    def test_cli_check_only_mode(self) -> None:
        res_ok = REPO_ROOT / "examples" / "results" / "example.result.json"
        p_ok = subprocess.run(
            [sys.executable, str(TOOLS_DIR / "valkire2vex.py"), "--results", str(res_ok), "--check-only"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(p_ok.returncode, 0, msg=p_ok.stderr)
        self.assertIn("OK [valkire.result.v1]", p_ok.stdout)

        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "bad.json"
            bad.write_text(
                json.dumps(
                    {
                        "schema_version": "valkire.result.v1",
                        "results": [
                            {
                                "rule_id": "BAD",
                                "verdict": "blocked_by_control",
                                "product_purl": "pkg:deb/a@1",
                                "checked_at": "not-iso",
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            p_bad = subprocess.run(
                [sys.executable, str(TOOLS_DIR / "valkire2vex.py"), "--results", str(bad), "--check-only"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_bad.returncode, 1)
            self.assertIn("ERROR:", p_bad.stderr)

    def test_insufficient_data_and_rule_sha3_256(self) -> None:
        rule_hash = "b" * 64
        r = _base_result("insufficient_data", rule_sha3_256=rule_hash)
        rules = {"VLK-BDU-2024-04914": _sample_rule()}
        ovx = v2v.to_openvex([r], rules, "socsystem", ts="2026-12-24T12:00:00Z")
        stmt = ovx["statements"][0]
        self.assertEqual(stmt["status"], "under_investigation")
        self.assertNotEqual(stmt["status"], "fixed")
        self.assertIn(f"rule_sha3_256={rule_hash}", stmt["status_notes"])

        cdx = v2v.to_cdx([r], rules, ts="2026-12-24T12:00:00Z")
        analysis = cdx["vulnerabilities"][0]["analysis"]
        self.assertEqual(analysis["state"], "in_triage")
        self.assertNotEqual(analysis["state"], "resolved")
        self.assertIn(f"rule_sha3_256={rule_hash}", analysis["detail"])


if __name__ == "__main__":
    unittest.main()
