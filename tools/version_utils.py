#!/usr/bin/env python3
"""Isolated, stdlib-only version comparison utilities for VALKIRE Standard v1.2."""

from __future__ import annotations

import re
from typing import Any

DISTRO_TOKENS = ("astra", "redos", "alt", "deb", "ubuntu", "el", "rhel", "centos", "alpine")


def parse_version_core(raw: str) -> tuple[int, tuple[int, ...], str]:
    """Parse version string into (epoch, numeric_core_tuple, raw_normalized).

    Examples:
      '8.5.1'                      -> (0, (8, 5, 1), '8.5.1')
      '9.8p1-1'                    -> (0, (9, 8, 1), '9.8p1-1')
      '1:9.6p1-2~deb10u1astra8se5' -> (1, (9, 6, 1), '1:9.6p1-2~deb10u1astra8se5')
      '8.7p1-38.el9_4.1.redos'     -> (0, (8, 7, 1), '8.7p1-38.el9_4.1.redos')
    """
    s = raw.strip()
    epoch = 0
    rest = s
    if ":" in rest:
        ep_part, after = rest.split(":", 1)
        if ep_part.isdigit():
            epoch = int(ep_part)
            rest = after
    upstream = re.split(r"[-~+]", rest, maxsplit=1)[0]
    nums = tuple(int(x) for x in re.findall(r"\d+", upstream))
    return epoch, nums, s


def has_distro_tag(raw: str) -> bool:
    """Return True if version string contains an epoch or distro packaging token."""
    low = raw.lower()
    return ":" in low or any(tok in low for tok in DISTRO_TOKENS)


def compare_num_tuples(a: tuple[int, ...], b: tuple[int, ...]) -> int:
    """Compare two numeric version tuples with zero-padding."""
    max_len = max(len(a), len(b))
    pa = a + (0,) * (max_len - len(a))
    pb = b + (0,) * (max_len - len(b))
    if pa < pb:
        return -1
    if pa > pb:
        return 1
    return 0


def is_version_patched(
    installed: str,
    fixed_versions: list[str] | None = None,
    backport_versions: dict[str, list[str]] | None = None,
) -> tuple[bool, str]:
    """Check whether installed version is patched via exact backport or upstream fixed version."""
    inst = installed.strip()
    if not inst:
        return False, "empty installed version"

    bp_map = backport_versions or {}
    for distro, versions in bp_map.items():
        if not isinstance(versions, list):
            continue
        for bp in versions:
            if inst == str(bp).strip():
                return True, f"exact backport match ({distro}: {bp})"

    fixed_list = [str(v).strip() for v in (fixed_versions or []) if str(v).strip()]
    if not fixed_list:
        return False, "no fixed_versions or matching backport"

    if inst in fixed_list:
        return True, f"exact fixed version match ({inst})"

    inst_epoch, inst_nums, _ = parse_version_core(inst)
    if not inst_nums:
        return False, f"unparseable installed version ({inst})"

    # Distro-tagged versions must match backports unless upstream core >= fixed on same branch/max
    inst_is_distro = has_distro_tag(inst)

    same_branch_fixed: list[tuple[int, tuple[int, ...], str]] = []
    all_fixed: list[tuple[int, tuple[int, ...], str]] = []
    for fv in fixed_list:
        fe, fn, _ = parse_version_core(fv)
        if fn:
            all_fixed.append((fe, fn, fv))
            if len(inst_nums) >= 2 and len(fn) >= 2 and inst_nums[:2] == fn[:2]:
                same_branch_fixed.append((fe, fn, fv))

    if same_branch_fixed:
        best_fe, best_fn, best_fv = max(same_branch_fixed, key=lambda x: x[1])
        cmp = compare_num_tuples(inst_nums, best_fn)
        if cmp >= 0 and not inst_is_distro:
            return True, f"installed {inst} >= branch fixed {best_fv}"
        if cmp > 0 and inst_is_distro:
            return True, f"installed {inst} > branch fixed {best_fv}"
        return False, f"installed {inst} < branch fixed {best_fv}"

    if all_fixed:
        max_fe, max_fn, max_fv = max(all_fixed, key=lambda x: x[1])
        cmp = compare_num_tuples(inst_nums, max_fn)
        if cmp >= 0 and not inst_is_distro:
            return True, f"installed {inst} >= max fixed {max_fv}"
        if cmp > 0 and inst_is_distro:
            return True, f"installed {inst} > max fixed {max_fv}"
        return False, f"installed {inst} < max fixed {max_fv}"

    return False, "no comparable fixed versions"
