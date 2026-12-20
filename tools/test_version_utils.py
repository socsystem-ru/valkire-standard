#!/usr/bin/env python3
"""Unit tests for tools/version_utils.py (VALKIRE Standard v1.2)."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from version_utils import compare_num_tuples, has_distro_tag, is_version_patched, parse_version_core


class TestVersionUtils(unittest.TestCase):
    def test_parse_version_core_cases(self) -> None:
        self.assertEqual(parse_version_core("8.5.1")[:2], (0, (8, 5, 1)))
        self.assertEqual(parse_version_core("9.8p1-1")[:2], (0, (9, 8, 1)))
        self.assertEqual(parse_version_core("1:9.6p1-2~deb10u1astra8se5")[:2], (1, (9, 6, 1)))
        self.assertEqual(parse_version_core("8.7p1-38.el9_4.1.redos")[:2], (0, (8, 7, 1)))

    def test_has_distro_tag(self) -> None:
        self.assertTrue(has_distro_tag("1:9.6p1-2~deb10u1astra8se5"))
        self.assertTrue(has_distro_tag("8.7p1-38.el9_4.1.redos"))
        self.assertTrue(has_distro_tag("9.6p1-alt2.gost"))
        self.assertFalse(has_distro_tag("9.8p1"))

    def test_compare_num_tuples_padding(self) -> None:
        self.assertEqual(compare_num_tuples((2, 4), (2, 4, 0)), 0)
        self.assertEqual(compare_num_tuples((2, 4, 57), (2, 4, 62)), -1)
        self.assertEqual(compare_num_tuples((9, 9, 1), (9, 8, 1)), 1)

    def test_exact_backport_astra_redos_alt(self) -> None:
        bp = {
            "astra": ["1:9.6p1-2~deb10u1astra8se5"],
            "redos": ["8.7p1-38.el9_4.1.redos"],
            "altlinux": ["9.6p1-alt2.gost"],
        }
        for inst in ("1:9.6p1-2~deb10u1astra8se5", "8.7p1-38.el9_4.1.redos", "9.6p1-alt2.gost"):
            ok, reason = is_version_patched(inst, ["9.8p1"], bp)
            self.assertTrue(ok, msg=f"{inst} should be patched: {reason}")
            self.assertIn("exact backport", reason)

    def test_unpatched_distro_version_not_false_patched(self) -> None:
        ok, _ = is_version_patched("1:9.2p1-2+deb12u2", ["9.8p1"], {"debian": ["1:9.2p1-2+deb12u3"]})
        self.assertFalse(ok)

    def test_same_branch_lts_comparison(self) -> None:
        ok_old, _ = is_version_patched("2.4.57", ["2.4.60", "2.4.62"], {})
        self.assertFalse(ok_old)
        ok_new, _ = is_version_patched("2.4.62", ["2.4.60", "2.4.62"], {})
        self.assertTrue(ok_new)
        ok_newer, _ = is_version_patched("2.4.63", ["2.4.60", "2.4.62"], {})
        self.assertTrue(ok_newer)


if __name__ == "__main__":
    unittest.main()
