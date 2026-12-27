#!/usr/bin/env python3
"""Isolated, stdlib-only EVR version comparison utilities for VALKIRE Standard v1.3.1.

Implements deterministic, zero-dependency version comparison across three explicit schemes:
  - dpkg:    Debian Policy §5.6.12 (Astra Linux, Debian, Ubuntu, Osnova)
  - rpm:     rpmvercmp semantics with '~' and '^' (RED OS, ALT Linux, ROSA, RHEL/EL)
  - generic: upstream/semver-aware comparison (pre-release alpha/beta/rc < release; 1.0.1e < 1.0.1f)
"""

from __future__ import annotations

from functools import cmp_to_key
import re
from typing import Any

DISTRO_TOKENS = ("astra", "redos", "alt", "deb", "ubuntu", "el", "rhel", "centos", "alpine", "osnova", "rosa", "mos")
DPKG_TOKENS = ("astra", "deb", "ubuntu", "osnova")
RPM_TOKENS = ("redos", "alt", "rosa", "mos", "rhel", "centos", "el7", "el8", "el9", "el10", ".el")
VALID_SCHEMES = ("dpkg", "rpm", "generic")

_DISTRO_ALIASES: dict[str, tuple[str, ...]] = {
    "astra": ("astra",),
    "debian": ("deb", "debian"),
    "ubuntu": ("ubuntu",),
    "osnova": ("osnova",),
    "redos": ("redos",),
    "alt": ("alt",),
    "rosa": ("rosa",),
    "rhel": ("rhel", "el7", "el8", "el9", "el10", ".el"),
    "centos": ("centos",),
    "alpine": ("alpine",),
}

_PRERELEASE_RE = re.compile(r"(?:^|[-._~])(alpha|beta|rc|pre|dev|snapshot)\d*", re.I)
_NUMERIC_RELEASE_RE = re.compile(r"-\d+(?:[.\d]*)?$")
_GIT_SHA_RE = re.compile(r"^[0-9a-fA-F]{40}$")
_UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_HAS_DIGIT_RE = re.compile(r"\d")


def is_valid_package_version(raw: str) -> tuple[bool, str]:
    """Validate that a string represents a package version (not empty, Git SHA, UUID, or word without digits)."""
    s = str(raw or "").strip()
    if not s:
        return False, "пустая строка версии"
    if _UUID_RE.match(s):
        return False, f"значение '{s}' является UUID, а не версией пакета"
    if _GIT_SHA_RE.match(s):
        return False, f"значение '{s}' является 40-символьным Git-идентификатором ревизии, а не версией пакета"
    if not _HAS_DIGIT_RE.search(s):
        return False, f"значение '{s}' не содержит цифр и не является версией пакета"
    return True, "ok"


def _clean_version(raw: str, *, strip_trailing_dot: bool = False) -> str:
    s = str(raw or "").strip()
    # Strip trailing parser artifacts like '2.5.4:' (never touch valid '1:2.5.4')
    while s.endswith(":"):
        s = s[:-1]
    if strip_trailing_dot:
        while s.endswith(".") and len(s) > 1 and s[-2].isdigit():
            s = s[:-1]
    return s


def parse_version_core(raw: str) -> tuple[int, tuple[int, ...], str]:
    """Parse version string into (epoch, numeric_core_tuple, raw_normalized)."""
    s = _clean_version(raw)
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
    low = _clean_version(raw).lower()
    return ":" in low or any(tok in low for tok in DISTRO_TOKENS)


def infer_distro_family(raw: str) -> str | None:
    """Infer canonical distro family from a version string or distro label."""
    low = str(raw or "").strip().lower()
    if not low:
        return None
    for fam, tokens in _DISTRO_ALIASES.items():
        if any(tok in low for tok in tokens):
            return fam
    return None


def detect_version_scheme(a: str, b: str = "", explicit: str | None = None) -> str:
    """Determine comparison scheme: explicit ('dpkg'|'rpm'|'generic') or deterministic auto-detect."""
    if explicit:
        ex = str(explicit).strip().lower()
        if ex in VALID_SCHEMES:
            return ex
    both = f"{a} {b}".lower()
    if any(t in both for t in DPKG_TOKENS):
        return "dpkg"
    if any(t in both for t in RPM_TOKENS):
        return "rpm"
    ca, cb = _clean_version(a), _clean_version(b)
    if not _PRERELEASE_RE.search(ca) and not _PRERELEASE_RE.search(cb):
        if _NUMERIC_RELEASE_RE.search(ca) or _NUMERIC_RELEASE_RE.search(cb):
            return "dpkg"
    return "generic"


def split_evr(raw: str, *, strip_trailing_dot: bool = False) -> tuple[int, str, str]:
    """Split version into (epoch, upstream, release) per Debian/RPM EVR rules."""
    s = _clean_version(raw, strip_trailing_dot=strip_trailing_dot)
    epoch = 0
    rest = s
    if ":" in rest:
        ep_part, after = rest.split(":", 1)
        if ep_part.isdigit():
            epoch = int(ep_part)
            rest = after
    if "-" in rest:
        upstream, release = rest.rsplit("-", 1)
    else:
        upstream, release = rest, ""
    return epoch, upstream, release


def _dpkg_char_order(c: str) -> int:
    """Debian Policy §5.6.12 character sort order: '~' < '' < letters < non-letters."""
    if not c:
        return 0
    if c == "~":
        return -1
    if c.isalpha():
        return ord(c)
    return ord(c) + 256


def _dpkg_cmp_part(a: str, b: str) -> int:
    """Compare Debian upstream_version or debian_revision string per Policy §5.6.12."""
    ia, ib = 0, 0
    la, lb = len(a), len(b)
    while ia < la or ib < lb:
        # 1. Non-digit prefix comparison
        while (ia < la and not a[ia].isdigit()) or (ib < lb and not b[ib].isdigit()):
            ca = a[ia] if (ia < la and not a[ia].isdigit()) else ""
            cb = b[ib] if (ib < lb and not b[ib].isdigit()) else ""
            oa, ob = _dpkg_char_order(ca), _dpkg_char_order(cb)
            if oa != ob:
                return -1 if oa < ob else 1
            if ca:
                ia += 1
            if cb:
                ib += 1
        # 2. Digit run comparison (numerical value, leading zeros ignored)
        ja = ia
        while ja < la and a[ja].isdigit():
            ja += 1
        jb = ib
        while jb < lb and b[jb].isdigit():
            jb += 1
        na = int(a[ia:ja]) if ja > ia else 0
        nb = int(b[ib:jb]) if jb > ib else 0
        if na != nb:
            return -1 if na < nb else 1
        ia, ib = ja, jb
    return 0


def compare_dpkg(a: str, b: str) -> int:
    """Compare two Debian/Astra/Ubuntu EVR strings (returns -1, 0, or 1)."""
    ea, ua, ra = split_evr(a, strip_trailing_dot=False)
    eb, ub, rb = split_evr(b, strip_trailing_dot=False)
    if ea != eb:
        return -1 if ea < eb else 1
    c = _dpkg_cmp_part(ua, ub)
    if c != 0:
        return c
    return _dpkg_cmp_part(ra or "0", rb or "0")


def _rpm_cmp_part(a: str, b: str) -> int:
    """Compare RPM version or release segment per rpmvercmp (with '~' and '^')."""
    ia, ib = 0, 0
    la, lb = len(a), len(b)
    while ia < la or ib < lb:
        while ia < la and not a[ia].isalnum() and a[ia] not in ("~", "^"):
            ia += 1
        while ib < lb and not b[ib].isalnum() and b[ib] not in ("~", "^"):
            ib += 1
        # Handle '~' (always sorts earlier than anything, including end of string)
        if (ia < la and a[ia] == "~") or (ib < lb and b[ib] == "~"):
            if ia >= la or a[ia] != "~":
                return 1
            if ib >= lb or b[ib] != "~":
                return -1
            ia += 1
            ib += 1
            continue
        # Handle '^' (sorts later than end of string, earlier than anything else)
        if (ia < la and a[ia] == "^") or (ib < lb and b[ib] == "^"):
            if ia >= la:
                return -1
            if ib >= lb:
                return 1
            if a[ia] != "^":
                return 1
            if b[ib] != "^":
                return -1
            ia += 1
            ib += 1
            continue
        if ia >= la or ib >= lb:
            break
        is_num_a = a[ia].isdigit()
        is_num_b = b[ib].isdigit()
        if is_num_a != is_num_b:
            return 1 if is_num_a else -1
        ja = ia
        while ja < la and (a[ja].isdigit() if is_num_a else a[ja].isalpha()):
            ja += 1
        jb = ib
        while jb < lb and (b[jb].isdigit() if is_num_b else b[jb].isalpha()):
            jb += 1
        sa, sb = a[ia:ja], b[ib:jb]
        if is_num_a:
            na, nb = int(sa), int(sb)
            if na != nb:
                return -1 if na < nb else 1
        else:
            if sa != sb:
                return -1 if sa < sb else 1
        ia, ib = ja, jb
    if ia >= la and ib >= lb:
        return 0
    return -1 if ia >= la else 1


def compare_rpm(a: str, b: str) -> int:
    """Compare two RPM EVR strings (returns -1, 0, or 1)."""
    ea, ua, ra = split_evr(a, strip_trailing_dot=False)
    eb, ub, rb = split_evr(b, strip_trailing_dot=False)
    if ea != eb:
        return -1 if ea < eb else 1
    c = _rpm_cmp_part(ua, ub)
    if c != 0:
        return c
    if not ra and not rb:
        return 0
    if not ra:
        return -1
    if not rb:
        return 1
    return _rpm_cmp_part(ra, rb)


def _generic_key(raw: str) -> tuple[int, list[tuple[int, int, str]], int, str]:
    """Build deterministic sort key for generic/semver versions (pre-release < release; 1.0.1e < 1.0.1f)."""
    s = _clean_version(raw, strip_trailing_dot=True)
    epoch = 0
    if ":" in s:
        ep, rest = s.split(":", 1)
        if ep.isdigit():
            epoch = int(ep)
            s = rest
    m = _PRERELEASE_RE.search(s)
    if m:
        main_part = s[:m.start()]
        pre_flag = 0
        pre_part = s[m.start():].lower()
    else:
        main_part = s
        pre_flag = 1
        pre_part = ""
    tokens: list[tuple[int, int, str]] = []
    for tok in re.findall(r"\d+|[a-zA-Z]+", main_part):
        if tok.isdigit():
            tokens.append((1, int(tok), ""))
        else:
            tokens.append((0, 0, tok.lower()))
    return epoch, tokens, pre_flag, pre_part


def compare_generic(a: str, b: str) -> int:
    """Compare two generic/semver version strings (returns -1, 0, or 1)."""
    ea, ta, pa, pra = _generic_key(a)
    eb, tb, pb, prb = _generic_key(b)
    if ea != eb:
        return -1 if ea < eb else 1
    n = max(len(ta), len(tb))
    for i in range(n):
        xa = ta[i] if i < len(ta) else (1, 0, "")
        xb = tb[i] if i < len(tb) else (1, 0, "")
        if xa != xb:
            return -1 if xa < xb else 1
    if pa != pb:
        return -1 if pa < pb else 1
    if pra != prb:
        return -1 if pra < prb else 1
    return 0


def compare_evr(a: str, b: str, scheme: str | None = None) -> int:
    """Compare two version strings using explicit or auto-detected EVR scheme (-1, 0, 1)."""
    eff = detect_version_scheme(a, b, explicit=scheme)
    if eff == "dpkg":
        return compare_dpkg(a, b)
    if eff == "rpm":
        return compare_rpm(a, b)
    return compare_generic(a, b)


def compare_num_tuples(a: tuple[int, ...], b: tuple[int, ...]) -> int:
    """Legacy helper kept for backward compatibility."""
    n = max(len(a), len(b))
    for i in range(n):
        va = a[i] if i < len(a) else 0
        vb = b[i] if i < len(b) else 0
        if va < vb:
            return -1
        if va > vb:
            return 1
    return 0


def evaluate_version_status(
    installed_version: str,
    fixed_versions: list[str] | None,
    backport_versions: dict[str, list[str]] | None = None,
    *,
    version_scheme: str | None = None,
    distro: str | None = None,
) -> tuple[str, str]:
    """Single source of truth for version evaluation (used by both linter and runtime).

    Returns (status, reason) where status in {'PATCHED', 'VULNERABLE', 'INSUFFICIENT_DATA'}.
    Result is strictly invariant to element ordering in fixed_versions / backport_versions.
    """
    ok_inst, err_inst = is_valid_package_version(installed_version)
    if not ok_inst:
        return "INSUFFICIENT_DATA", f"некорректная установленная версия: {err_inst}"

    inst = _clean_version(installed_version, strip_trailing_dot=False)
    inst_fam = infer_distro_family(distro or "") or infer_distro_family(inst)

    # 1. Distro-isolated backport check
    if isinstance(backport_versions, dict) and backport_versions:
        candidate_groups: list[tuple[str, list[str]]] = []
        for bp_distro, versions in backport_versions.items():
            if not isinstance(versions, list):
                continue
            bp_fam = infer_distro_family(str(bp_distro))
            # If installed distro family is known, only match backports from the same distro family
            if inst_fam and bp_fam and bp_fam != inst_fam:
                continue
            candidate_groups.append((str(bp_distro), versions))

        for bp_distro, versions in candidate_groups:
            valid_bps = []
            for bp in versions:
                bp_str = _clean_version(str(bp), strip_trailing_dot=False)
                if is_valid_package_version(bp_str)[0]:
                    valid_bps.append(bp_str)
            if inst in valid_bps:
                return "PATCHED", f"exact backport match ({bp_distro}: {inst})"
            # Distro-specific EVR >= backport check when same distro family matches
            if valid_bps and inst_fam and infer_distro_family(bp_distro) == inst_fam:
                bp_scheme = detect_version_scheme(inst, valid_bps[0], explicit=version_scheme)
                max_bp = max(valid_bps, key=cmp_to_key(lambda x, y: compare_evr(x, y, scheme=bp_scheme)))
                if compare_evr(inst, max_bp, scheme=bp_scheme) >= 0:
                    return "PATCHED", f"версия '{inst}' >= исправленного бэкпорта ({bp_distro}: '{max_bp}')"

    # 2. Validate fixed_versions
    raw_fixed = [str(v).strip() for v in (fixed_versions or []) if str(v).strip()]
    valid_fixed: list[str] = []
    invalid_fixed: list[str] = []
    for fv in raw_fixed:
        ok_fv, _ = is_valid_package_version(fv)
        if ok_fv:
            valid_fixed.append(_clean_version(fv, strip_trailing_dot=False))
        else:
            invalid_fixed.append(fv)

    if not valid_fixed:
        if invalid_fixed:
            return "INSUFFICIENT_DATA", f"невалидные значения в fixed_versions: {invalid_fixed}"
        return "INSUFFICIENT_DATA", "отсутствуют fixed_versions и подходящие backport_versions"

    if inst in valid_fixed:
        return "PATCHED", f"версия '{inst}' входит в fixed_versions"

    # 3. EVR / branch-aware comparison (strictly order-independent via cmp_to_key)
    inst_epoch, inst_nums, _ = parse_version_core(inst)
    if not inst_nums:
        return "INSUFFICIENT_DATA", f"не удалось разобрать числовое ядро версии '{inst}'"

    candidates: list[tuple[tuple[int, ...], str]] = []
    for fv in valid_fixed:
        fe, fn, _ = parse_version_core(fv)
        if not fn:
            continue
        # Prevent false PATCHED when distro epoch (e.g. 1:9.2p1) is compared against upstream (9.8p1)
        if has_distro_tag(inst) and inst_epoch > 0 and fe != inst_epoch:
            continue
        candidates.append((fn, fv))

    if not candidates:
        return "VULNERABLE", f"версия '{inst}' не найдена среди применимых fixed_versions/backport_versions"

    eff_scheme = detect_version_scheme(inst, candidates[0][1], explicit=version_scheme)
    evr_key = cmp_to_key(lambda x, y: compare_evr(x, y, scheme=eff_scheme))

    same_branch = [
        fv for fn, fv in candidates
        if len(inst_nums) >= 2 and len(fn) >= 2 and inst_nums[:2] == fn[:2]
    ]
    if same_branch:
        target = max(same_branch, key=evr_key)
        if compare_evr(inst, target, scheme=eff_scheme) >= 0:
            return "PATCHED", f"версия '{inst}' >= исправленной версии ветки '{target}'"
        return "VULNERABLE", f"версия '{inst}' < исправленной версии ветки '{target}'"

    max_fixed = max((fv for _, fv in candidates), key=evr_key)
    if compare_evr(inst, max_fixed, scheme=eff_scheme) >= 0:
        return "PATCHED", f"версия '{inst}' >= максимальной исправленной версии '{max_fixed}'"
    return "VULNERABLE", f"версия '{inst}' < исправленной версии '{max_fixed}'"


def is_version_patched(
    installed_version: str,
    fixed_versions: list[str] | None,
    backport_versions: dict[str, list[str]] | None = None,
    *,
    version_scheme: str | None = None,
    distro: str | None = None,
) -> tuple[bool, str]:
    """Return (is_patched, reason) using the single unified evaluate_version_status engine."""
    status, reason = evaluate_version_status(
        installed_version,
        fixed_versions,
        backport_versions,
        version_scheme=version_scheme,
        distro=distro,
    )
    return (status == "PATCHED"), reason


def is_fixed(
    installed_version: str,
    fixed_versions: list[str] | None,
    version_scheme: str | None = None,
    backport_table: dict[str, list[str]] | None = None,
    *,
    distro: str | None = None,
) -> tuple[bool, str]:
    """Alias for is_version_patched(installed_version, fixed_versions, ...)."""
    return is_version_patched(
        installed_version,
        fixed_versions,
        backport_table,
        version_scheme=version_scheme,
        distro=distro,
    )
