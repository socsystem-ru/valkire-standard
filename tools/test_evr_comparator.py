"""Stdlib unittest EVR conformance & cross-check suite for VALKIRE Standard v1.3.1.

Zero external dependencies (runs under `python3 -m unittest discover -s tools` and `pytest`).
"""
from __future__ import annotations

import json
from pathlib import Path
import shutil
import subprocess
import unittest

try:
    from valkire_feed.version_utils import (
        compare_evr,
        detect_version_scheme,
        evaluate_version_status,
        is_valid_package_version,
        is_version_patched,
    )
    from valkire_feed.valkire_lint import (
        LINTER_VERSION,
        evaluate_whitebox_vex,
        evaluate_whitebox_vex_status,
        lint_rule,
    )
except ImportError:
    from version_utils import (
        compare_evr,
        detect_version_scheme,
        evaluate_version_status,
        is_valid_package_version,
        is_version_patched,
    )
    from valkire_lint import (
        LINTER_VERSION,
        evaluate_whitebox_vex,
        evaluate_whitebox_vex_status,
        lint_rule,
    )


class TestEVRComparator(unittest.TestCase):
    def test_linter_version_bumped(self) -> None:
        self.assertEqual(LINTER_VERSION, "1.3.1")

    def test_evr_golden_vectors(self) -> None:
        cases = [
            ("34.0.1847.116", "34.0.1847.116-1", "dpkg", -1),
            ("3.1.2-2.1", "3.1.2-3", "dpkg", -1),
            ("3.1.10-6.25", "3.1.10-8.28", "dpkg", -1),
            ("3.4.0-1.7", "3.4.0-1.9", "dpkg", -1),
            ("3.4.0-4.19", "3.4.0-5.22", "dpkg", -1),
            ("1.0.1e-3ubuntu1", "1.0.1f-1ubuntu2.7", "dpkg", -1),
            ("1.0.1f-1ubuntu2.5", "1.0.1f-1ubuntu2.7", "dpkg", -1),
            ("1.0~rc1", "1.0", "dpkg", -1),
            ("1:9.6p1-2~deb10u1astra8se5", "1:9.6p1-2~deb10u1astra8se6", "dpkg", -1),
            ("0:9.9.9", "1:1.0.0", "dpkg", -1),
            ("1.0a", "1.0.", "dpkg", -1),
            ("1.0+", "1.0.", "dpkg", -1),
            ("1.0", "1.0-0", "dpkg", 0),
            ("8.7p1-38.el9_4.1.redos", "8.7p1-38.el9_4.2.redos", "rpm", -1),
            ("5.44-alt2", "5.44-alt3", "rpm", -1),
            ("1.0~beta1-1", "1.0-1", "rpm", -1),
            ("1.0-1", "1.0^20260101-1", "rpm", -1),
            ("2.5-beta1", "2.5", "generic", -1),
            ("2.5-rc1", "2.5", "generic", -1),
            ("1.0.1e", "1.0.1f", "generic", -1),
            ("2.5.4", "2.5.4:", "generic", 0),
            ("4.25", "4.25.", "generic", 0),
        ]
        for a, b, scheme, expected in cases:
            with self.subTest(a=a, b=b, scheme=scheme):
                self.assertEqual(compare_evr(a, b, scheme=scheme), expected)
                self.assertEqual(compare_evr(b, a, scheme=scheme), -expected)

    def test_scheme_auto_detection(self) -> None:
        self.assertEqual(detect_version_scheme("1:9.6p1-2~deb10u1astra8se5"), "dpkg")
        self.assertEqual(detect_version_scheme("8.7p1-38.el9_4.1.redos"), "rpm")
        self.assertEqual(detect_version_scheme("5.44-alt3"), "rpm")
        self.assertEqual(detect_version_scheme("34.0.1847.116", "34.0.1847.116-1"), "dpkg")
        self.assertEqual(detect_version_scheme("2.5-beta1", "2.5"), "generic")

    def test_order_invariance_and_linter_library_parity(self) -> None:
        # Must NOT depend on array order and linter & library MUST agree 100%
        for fixed_list in (["2.4.60-1", "2.4.60-3"], ["2.4.60-3", "2.4.60-1"]):
            st_lib, _ = evaluate_version_status("2.4.60-2", fixed_list)
            st_lint, _ = evaluate_whitebox_vex_status(
                {"package_name": "httpd", "fixed_versions": fixed_list},
                {"package_name": "httpd", "installed_version": "2.4.60-2"},
            )
            self.assertEqual(st_lib, "VULNERABLE")
            self.assertEqual(st_lint, st_lib)

        st_lib2, _ = evaluate_version_status("2.4.61", ["2.4.60", "2.4.62"])
        st_lint2, _ = evaluate_whitebox_vex_status(
            {"package_name": "httpd", "fixed_versions": ["2.4.60", "2.4.62"]},
            {"package_name": "httpd", "installed_version": "2.4.61"},
        )
        self.assertEqual(st_lib2, "VULNERABLE")
        self.assertEqual(st_lint2, "VULNERABLE")

    def test_missing_data_and_wrong_package_not_patched(self) -> None:
        vex = {"package_name": "openssl", "fixed_versions": ["3.0.14"]}
        st_empty, _ = evaluate_whitebox_vex_status(vex, {"package_name": "openssl", "installed_version": ""})
        self.assertEqual(st_empty, "INSUFFICIENT_DATA")
        st_wrong_pkg, _ = evaluate_whitebox_vex_status(vex, {"package_name": "curl", "installed_version": "3.0.14"})
        self.assertEqual(st_wrong_pkg, "NOT_APPLICABLE")

    def test_rejects_git_sha_and_non_version_words(self) -> None:
        self.assertFalse(is_valid_package_version("publication")[0])
        self.assertFalse(is_valid_package_version("cce2dbdf1234567890abcdef1234567890abcdef")[0])
        self.assertFalse(is_valid_package_version("")[0])
        self.assertTrue(is_valid_package_version("1:9.6p1-2~deb10u1astra8se5")[0])
        st_pub, _ = evaluate_version_status("publication", ["publication"])
        self.assertEqual(st_pub, "INSUFFICIENT_DATA")

    def test_distro_isolated_backports(self) -> None:
        bps = {"astra": ["1:9.6p1-2~deb10u1astra8se6"], "redos": ["8.7p1-38.el9_4.2.redos"]}
        st_astra, _ = evaluate_version_status("1:9.6p1-2~deb10u1astra8se6", ["9.8p1"], bps, distro="astra")
        self.assertEqual(st_astra, "PATCHED")
        # Redos host must NOT be patched by Astra backport
        st_cross, _ = evaluate_version_status("8.7p1-38.el9_4.1.redos", ["9.8p1"], bps, distro="redos")
        self.assertEqual(st_cross, "VULNERABLE")

    def test_cross_check_against_system_dpkg(self) -> None:
        if not shutil.which("dpkg"):
            self.skipTest("dpkg not installed on host")
        pairs = [
            ("34.0.1847.116", "34.0.1847.116-1"),
            ("3.1.2-2.1", "3.1.2-3"),
            ("1.0.1e-3ubuntu1", "1.0.1f-1ubuntu2.7"),
            ("1.0~rc1", "1.0"),
            ("1.0~rc1", "1.0~rc2"),
            ("1:9.6p1-2~deb10u1astra8se5", "1:9.6p1-2~deb10u1astra8se6"),
            ("2:1.0-1", "1:9.9-9"),
            ("1.0+dfsg-1", "1.0-1"),
            ("1.0a", "1.0."),
            ("1.0+", "1.0."),
            ("1.0", "1.0-0"),
            ("0:1.0", "1.0"),
            ("1.0-1~bpo12+1", "1.0-1"),
            ("1.0-1.1", "1.0-1+deb12u1"),
        ]
        for a, b in pairs:
            with self.subTest(a=a, b=b):
                ours = compare_evr(a, b, scheme="dpkg")
                lt = subprocess.run(["dpkg", "--compare-versions", a, "lt", b]).returncode == 0
                eq = subprocess.run(["dpkg", "--compare-versions", a, "eq", b]).returncode == 0
                gt = subprocess.run(["dpkg", "--compare-versions", a, "gt", b]).returncode == 0
                expected = -1 if lt else (0 if eq else (1 if gt else 99))
                self.assertEqual(ours, expected, f"dpkg mismatch on {a!r} vs {b!r}")

    def test_conformance_json_vectors_if_present(self) -> None:
        vec_path = Path(__file__).resolve().parent.parent / "conformance" / "evr_vectors.json"
        if not vec_path.exists():
            return
        data = json.loads(vec_path.read_text(encoding="utf-8"))
        for v in data.get("compare_vectors", []):
            self.assertEqual(compare_evr(v["a"], v["b"], scheme=v["scheme"]), v["expected"])
        for v in data.get("evaluation_vectors", []):
            st, _ = evaluate_version_status(v["installed"], v["fixed"])
            self.assertEqual(st, v["expected_status"])

    def test_whitebox_vex_linter_passes_previously_false_rejected_cards(self) -> None:
        cases = [
            ("34.0.1847.116", "34.0.1847.116-1", "dpkg"),
            ("3.1.2-2.1", "3.1.2-3", "dpkg"),
            ("1.0.1e-3ubuntu1", "1.0.1f-1ubuntu2.7", "dpkg"),
        ]
        for vuln_v, fix_v, scheme in cases:
            vex = {"package_name": "pkg", "fixed_versions": [fix_v], "version_scheme": scheme}
            is_vuln, _ = evaluate_whitebox_vex(vex, {"package_name": "pkg", "installed_version": vuln_v})
            is_patched_vuln, _ = evaluate_whitebox_vex(vex, {"package_name": "pkg", "installed_version": fix_v})
            self.assertTrue(is_vuln)
            self.assertFalse(is_patched_vuln)
            patched, _ = is_version_patched(vuln_v, [fix_v], version_scheme=scheme)
            self.assertFalse(patched)

    def test_fixed_versions_order_invariance(self) -> None:
        import itertools
        import random

        from version_utils import is_fixed

        rng = random.Random(42)
        root = Path(__file__).resolve().parent.parent
        cases: list[tuple[str, str, list[str], str | None]] = [
            ("multi_branch_same", "2.4.61", ["2.4.60", "2.4.62"], None),
            ("multi_branch_cross", "1.18.0-6.1", ["1.18.0-6.1", "1.20.1-1", "1.22.0-1"], "dpkg"),
            ("five_branches", "5.10.200", ["4.19.300", "5.4.260", "5.10.205", "5.15.140", "6.1.65"], None),
        ]
        # Add all canonical rules with fixed_versions and fixtures
        for rule_path in sorted((root / "examples" / "rules").glob("*.valkire.json")):
            rule = json.loads(rule_path.read_text(encoding="utf-8"))
            vex = rule.get("whitebox_vex") or {}
            fvs = vex.get("fixed_versions") or []
            if len(fvs) >= 2:
                scheme = vex.get("version_scheme")
                for fk in ("vulnerable_whitebox", "patched_whitebox"):
                    fx = (rule.get("fixtures") or {}).get(fk) or {}
                    inst = fx.get("installed_version")
                    if inst:
                        cases.append((f"{rule_path.name}:{fk}", inst, list(fvs), scheme))
        # Add conformance/evr_vectors.json evaluation vectors
        vec_path = root / "conformance" / "evr_vectors.json"
        if vec_path.exists():
            data = json.loads(vec_path.read_text(encoding="utf-8"))
            for idx, v in enumerate(data.get("evaluation_vectors", [])):
                if len(v.get("fixed") or []) >= 2:
                    cases.append((f"evr_vectors[{idx}]", v["installed"], list(v["fixed"]), None))

        for label, installed, fixed_list, scheme in cases:
            if len(fixed_list) <= 4:
                perms = list(itertools.permutations(fixed_list))
            else:
                perms = [tuple(fixed_list)]
                for _ in range(20):
                    buf = list(fixed_list)
                    rng.shuffle(buf)
                    perms.append(tuple(buf))
            base_status, _ = evaluate_version_status(installed, list(perms[0]), version_scheme=scheme)
            base_fixed, _ = is_fixed(installed, list(perms[0]), version_scheme=scheme)
            self.assertEqual(base_fixed, base_status == "PATCHED", label)
            for perm in perms[1:]:
                st, _ = evaluate_version_status(installed, list(perm), version_scheme=scheme)
                fx_bool, _ = is_fixed(installed, list(perm), version_scheme=scheme)
                self.assertEqual(st, base_status, f"order dependence in {label}: {perm}")
                self.assertEqual(fx_bool, base_fixed, f"is_fixed order dependence in {label}: {perm}")

    def test_uuid_and_error_code_rejected(self) -> None:
        import tempfile

        from valkire_lint import lint_rule

        ok, msg = is_valid_package_version("550e8400-e29b-41d4-a716-446655440000")
        self.assertFalse(ok)
        self.assertIn("UUID", msg)

        rule_path = sorted((Path(__file__).resolve().parent.parent / "examples" / "rules").glob("*.valkire.json"))[0]
        rule = json.loads(rule_path.read_text(encoding="utf-8"))
        rule.setdefault("whitebox_vex", {})["fixed_versions"] = ["550e8400-e29b-41d4-a716-446655440000"]
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "uuid_rule.valkire.json"
            p.write_text(json.dumps(rule), encoding="utf-8")
            errs, _ = lint_rule(p)
        self.assertTrue(any("[E_VERSION_FORMAT]" in e for e in errs), f"Expected [E_VERSION_FORMAT], got {errs}")


if __name__ == "__main__":
    unittest.main()
