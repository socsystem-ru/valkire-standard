#!/usr/bin/env python3
"""Unit and mutation tests for tools/valkire_lint.py (VALKIRE Standard v1)."""

from __future__ import annotations

import copy
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import valkire_lint


def _base_rule() -> dict:
    return {
        "schema_version": "valkire.rule.v1",
        "rule_id": "VLK-BDU-2024-00750",
        "identifiers": {
            "bdu_id": "BDU:2024-00750",
            "cve_ids": ["CVE-2024-23897"],
        },
        "meta": {
            "title": "Jenkins CLI arbitrary file read",
            "vendor": "Jenkins",
            "product": "jenkins",
            "severity_fstec": "critical",
            "has_exploit": "true",
            "validation_mode": "safe_check_and_vex",
            "sources": ["https://bdu.fstec.ru/vul/2024-00750"],
        },
        "safety": {
            "non_destructive": True,
            "allowed_methods": ["GET", "HEAD"],
            "max_requests": 1,
            "forbid_body_payload": True,
            "waf_bypass_forbidden": True,
            "rate_limit_rps": 2.0,
        },
        "external_probe": {
            "method": "HEAD",
            "path": "/",
            "expected_status_codes": [200, 403],
            "required_header_regex": {
                "X-Jenkins": r"^2\.(426\.[0-2]|44[01])",
            },
            "required_body_substrings": [],
            "forbidden_body_substrings": [],
        },
        "whitebox_vex": {
            "package_name": "jenkins",
            "fixed_versions": ["2.426.3", "2.442"],
            "backport_versions": {
                "redos": ["2.426.3-1.redos73"],
            },
            "required_module": None,
            "mitigating_controls": ["cli_disabled"],
        },
        "retest_2mr": {
            "closure_criteria": "Upgrade Jenkins to 2.442 or 2.426.3+ or disable CLI.",
            "recommended_remediation": "Upgrade Jenkins package.",
        },
        "fixtures": {
            "vulnerable_external": {
                "status_code": 403,
                "headers": {"x-jenkins": "2.441"},
                "body_snippet": "",
            },
            "patched_external": {
                "status_code": 403,
                "headers": {"X-Jenkins": "2.442"},
                "body_snippet": "",
            },
            "vulnerable_whitebox": {
                "package_name": "jenkins",
                "installed_version": "2.441",
                "enabled_modules": [],
                "config_flags": {},
            },
            "patched_whitebox": {
                "package_name": "jenkins",
                "installed_version": "2.426.3-1.redos73",
                "enabled_modules": [],
                "config_flags": {},
            },
        },
    }


class TestValkireLintFixtureExecution(unittest.TestCase):
    def _lint_dict(self, rule: dict) -> tuple[list[str], list[str]]:
        with tempfile.TemporaryDirectory() as td:
            fp = Path(td) / "rule.valkire.json"
            fp.write_text(json.dumps(rule, ensure_ascii=False), encoding="utf-8")
            return valkire_lint.lint_rule(fp)

    def test_valid_rule_executes_all_four_fixtures(self) -> None:
        errs, trace = self._lint_dict(_base_rule())
        self.assertEqual(errs, [])
        self.assertEqual(len(trace), 4)

    def test_external_vulnerable_fixture_wrong_status_fails(self) -> None:
        rule = _base_rule()
        rule["fixtures"]["vulnerable_external"]["status_code"] = 500
        errs, _ = self._lint_dict(rule)
        self.assertTrue(any("vulnerable_external" in e and "status_code=500" in e for e in errs))

    def test_external_vulnerable_fixture_missing_header_fails(self) -> None:
        rule = _base_rule()
        rule["fixtures"]["vulnerable_external"]["headers"] = {}
        errs, _ = self._lint_dict(rule)
        self.assertTrue(any("vulnerable_external" in e and "X-Jenkins" in e for e in errs))

    def test_external_patched_fixture_false_positive_fails(self) -> None:
        rule = _base_rule()
        rule["fixtures"]["patched_external"]["headers"] = {"X-Jenkins": "2.441"}
        errs, _ = self._lint_dict(rule)
        self.assertTrue(any("patched_external" in e and "false positive" in e for e in errs))

    def test_external_required_and_forbidden_body_substrings(self) -> None:
        rule = _base_rule()
        rule["external_probe"]["required_body_substrings"] = ["confluence"]
        rule["external_probe"]["forbidden_body_substrings"] = ["8.5.2"]
        rule["fixtures"]["vulnerable_external"]["body_snippet"] = "confluence 8.5.1"
        rule["fixtures"]["patched_external"]["headers"] = {"X-Jenkins": "2.441"}
        rule["fixtures"]["patched_external"]["body_snippet"] = "confluence 8.5.2"
        errs, _ = self._lint_dict(rule)
        self.assertEqual(errs, [])

        # Break vulnerable_external by injecting forbidden substring
        bad = copy.deepcopy(rule)
        bad["fixtures"]["vulnerable_external"]["body_snippet"] = "confluence 8.5.2"
        errs, _ = self._lint_dict(bad)
        self.assertTrue(any("запрещённая подстрока" in e for e in errs))

    def test_invalid_regex_in_probe_fails(self) -> None:
        rule = _base_rule()
        rule["external_probe"]["required_header_regex"]["X-Jenkins"] = "[unclosed"
        errs, _ = self._lint_dict(rule)
        self.assertTrue(any("Некорректный regex" in e for e in errs))

    def test_whitebox_vulnerable_fixture_actually_patched_fails(self) -> None:
        rule = _base_rule()
        rule["fixtures"]["vulnerable_whitebox"]["installed_version"] = "2.442"
        errs, _ = self._lint_dict(rule)
        self.assertTrue(any("vulnerable_whitebox" in e for e in errs))

    def test_whitebox_patched_fixture_still_vulnerable_fails(self) -> None:
        rule = _base_rule()
        # 2.441 is < 2.442 even though > 2.426.3 (multi-branch LTS + weekly)
        rule["fixtures"]["patched_whitebox"]["installed_version"] = "2.441"
        errs, _ = self._lint_dict(rule)
        self.assertTrue(any("patched_whitebox" in e and "false positive" in e for e in errs))

    def test_whitebox_mitigating_control_marks_patched(self) -> None:
        rule = _base_rule()
        rule["fixtures"]["patched_whitebox"]["installed_version"] = "2.441"
        rule["fixtures"]["patched_whitebox"]["config_flags"] = {"cli_disabled": "true"}
        errs, _ = self._lint_dict(rule)
        self.assertEqual(errs, [])

    def test_whitebox_required_module_enforced(self) -> None:
        rule = _base_rule()
        rule["whitebox_vex"]["required_module"] = "mod_proxy"
        rule["fixtures"]["vulnerable_whitebox"]["enabled_modules"] = []
        errs, _ = self._lint_dict(rule)
        self.assertTrue(any("mod_proxy" in e for e in errs))

        rule["fixtures"]["vulnerable_whitebox"]["enabled_modules"] = ["mod_proxy"]
        errs, _ = self._lint_dict(rule)
        self.assertEqual(errs, [])

    def test_whitebox_same_branch_version_comparison(self) -> None:
        rule = _base_rule()
        rule["whitebox_vex"]["fixed_versions"] = ["8.3.3", "8.4.3", "8.5.2"]
        rule["fixtures"]["vulnerable_whitebox"]["installed_version"] = "8.4.2"
        rule["fixtures"]["patched_whitebox"]["installed_version"] = "8.4.4"
        errs, _ = self._lint_dict(rule)
        self.assertEqual(errs, [])

    def test_whitebox_epoch_distro_backport_vs_upstream(self) -> None:
        rule = _base_rule()
        rule["external_probe"] = None
        rule["meta"]["validation_mode"] = "whitebox_vex_only"
        rule["whitebox_vex"] = {
            "package_name": "openssh-server",
            "fixed_versions": ["9.8p1"],
            "backport_versions": {"astra": ["1:9.6p1-2~deb10u1astra8se5"]},
            "required_module": None,
            "mitigating_controls": ["login_grace_time_zero"],
        }
        rule["fixtures"] = {
            "vulnerable_whitebox": {
                "package_name": "openssh-server",
                "installed_version": "1:9.6p1-1~deb10u1astra8se4",
                "enabled_modules": [],
                "config_flags": {},
            },
            "patched_whitebox": {
                "package_name": "openssh-server",
                "installed_version": "1:9.6p1-2~deb10u1astra8se5",
                "enabled_modules": [],
                "config_flags": {},
            },
        }
        errs, _ = self._lint_dict(rule)
        self.assertEqual(errs, [])

    def test_safety_contract_violation_fails(self) -> None:
        rule = _base_rule()
        rule["safety"]["non_destructive"] = False
        rule["safety"]["max_requests"] = 10
        errs, _ = self._lint_dict(rule)
        self.assertTrue(any("non_destructive" in e for e in errs))
        self.assertTrue(any("max_requests" in e for e in errs))

    def test_missing_safety_section_fails(self) -> None:
        rule = _base_rule()
        del rule["safety"]
        errs, _ = self._lint_dict(rule)
        self.assertTrue(any("секция safety обязательна" in e for e in errs))

    def test_probe_method_not_in_safety_allowed_methods_fails(self) -> None:
        rule = _base_rule()
        rule["safety"]["allowed_methods"] = ["GET"]
        rule["external_probe"]["method"] = "HEAD"
        errs, _ = self._lint_dict(rule)
        self.assertTrue(any("не разрешён в safety.allowed_methods" in e for e in errs))

    def test_required_body_regex_prevents_confluence_853_false_positive(self) -> None:
        probe = {
            "method": "GET",
            "path": "/login.action",
            "expected_status_codes": [200],
            "required_header_regex": {"X-Confluence-Request-Time": ".+"},
            "required_body_substrings": [],
            "required_body_regex": [
                r'ajs-version-number"\s+content="(8\.[0-2]\.\d+|8\.3\.[0-2]|8\.4\.[0-2]|8\.5\.[01])"'
            ],
            "forbidden_body_substrings": [],
        }
        for vuln_ver in ("8.0.0", "8.3.2", "8.4.2", "8.5.1"):
            ok, _ = valkire_lint.evaluate_external_probe(
                probe,
                {
                    "status_code": 200,
                    "headers": {"X-Confluence-Request-Time": "1733760000"},
                    "body_snippet": f'<meta name="ajs-version-number" content="{vuln_ver}">',
                },
            )
            self.assertTrue(ok, f"Expected vulnerable match for {vuln_ver}")

        for patched_ver in ("8.3.3", "8.4.3", "8.5.2", "8.5.3", "8.5.14", "8.6.0", "8.9.1"):
            ok, _ = valkire_lint.evaluate_external_probe(
                probe,
                {
                    "status_code": 200,
                    "headers": {"X-Confluence-Request-Time": "1733760001"},
                    "body_snippet": f'<meta name="ajs-version-number" content="{patched_ver}">',
                },
            )
            self.assertFalse(ok, f"False positive on patched Confluence {patched_ver}")

    def test_invalid_required_body_regex_fails(self) -> None:
        rule = _base_rule()
        rule["external_probe"]["required_body_regex"] = ["[broken"]
        errs, _ = self._lint_dict(rule)
        self.assertTrue(any("required_body_regex" in e for e in errs))

    def test_cli_exit_codes(self) -> None:
        script = str(Path(valkire_lint.__file__).resolve())
        with tempfile.TemporaryDirectory() as td:
            good_fp = Path(td) / "good.valkire.json"
            good_fp.write_text(json.dumps(_base_rule()), encoding="utf-8")
            rc_ok = subprocess.run([sys.executable, script, "-v", str(good_fp)], capture_output=True, text=True)
            self.assertEqual(rc_ok.returncode, 0)
            self.assertIn("4 fixtures executed", rc_ok.stdout)

            bad_rule = _base_rule()
            bad_rule["fixtures"]["patched_external"]["headers"] = {"X-Jenkins": "2.441"}
            bad_fp = Path(td) / "bad.valkire.json"
            bad_fp.write_text(json.dumps(bad_rule), encoding="utf-8")
            rc_fail = subprocess.run([sys.executable, script, str(bad_fp)], capture_output=True, text=True)
            self.assertEqual(rc_fail.returncode, 1)
            self.assertIn("[FAIL]", rc_fail.stdout)

            rc_usage = subprocess.run([sys.executable, script], capture_output=True, text=True)
            self.assertEqual(rc_usage.returncode, 2)


if __name__ == "__main__":
    unittest.main()
