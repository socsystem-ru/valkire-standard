#!/usr/bin/env python3
"""Open-source schema, safety, and fixture-execution linter for VALKIRE Standard v1 (.valkire.json).

Zero external dependencies (Python 3.10+ stdlib only).
License: Apache-2.0 (Copyright 2026 SOCSystem, https://socsystem.ru).
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Any

LINTER_VERSION = "1.3.1"

ALLOWED_METHODS = {"GET", "HEAD", "OPTIONS"}
ALLOWED_MODES = {
    "safe_check_and_vex",
    "safe_check_only",
    "whitebox_vex_only",
    "manual_review_only",
}
ALLOWED_SEVERITY = {"low", "medium", "high", "critical"}
ALLOWED_EXPLOIT = {"true", "false", "unknown"}
RULE_ID_RE = re.compile(r"^VLK-[A-Z0-9-]{4,48}$")
BDU_RE = re.compile(r"^BDU:\d{4}-\d{4,6}$")
FORBIDDEN_PATH_TOKENS = ("..", ";", "|", "`", "$(", "${", "<script", "'", "\"")
TRUTHY_FLAGS = {"true", "1", "yes", "enabled", "on"}
try:
    from .version_utils import (
        DISTRO_TOKENS,
        VALID_SCHEMES,
        compare_evr as _compare_evr,
        compare_num_tuples as _compare_num_tuples,
        evaluate_version_status as _evaluate_version_status,
        has_distro_tag as _has_distro_tag,
        is_valid_package_version as _is_valid_package_version,
        parse_version_core as _parse_version_core,
    )
except ImportError:
    from version_utils import (
        DISTRO_TOKENS,
        VALID_SCHEMES,
        compare_evr as _compare_evr,
        compare_num_tuples as _compare_num_tuples,
        evaluate_version_status as _evaluate_version_status,
        has_distro_tag as _has_distro_tag,
        is_valid_package_version as _is_valid_package_version,
        parse_version_core as _parse_version_core,
    )


def evaluate_external_probe(probe: dict[str, Any], fixture: dict[str, Any]) -> tuple[bool, list[str]]:
    """Execute external_probe rules against a single ValkireExternalFixture.

    Returns (is_vulnerable_match, failure_reasons).
    """
    reasons: list[str] = []

    if not isinstance(fixture, dict):
        return False, ["фикстура должна быть JSON-объектом"]

    status_code = fixture.get("status_code", 200)
    expected_codes = probe.get("expected_status_codes")
    if isinstance(expected_codes, list) and expected_codes:
        if status_code not in expected_codes:
            reasons.append(f"status_code={status_code} не входит в expected_status_codes={expected_codes}")

    raw_headers = fixture.get("headers") or {}
    if not isinstance(raw_headers, dict):
        return False, ["fixture.headers должен быть JSON-объектом"]
    headers_lc = {str(k).lower(): str(v) for k, v in raw_headers.items()}

    req_headers = probe.get("required_header_regex") or {}
    if isinstance(req_headers, dict):
        for hdr_name, pattern in req_headers.items():
            hdr_val = headers_lc.get(str(hdr_name).lower())
            if hdr_val is None:
                reasons.append(f"отсутствует обязательный заголовок '{hdr_name}'")
                continue
            try:
                if re.search(str(pattern), hdr_val) is None:
                    reasons.append(
                        f"заголовок '{hdr_name}'='{hdr_val}' не соответствует regex '{pattern}'"
                    )
            except re.error as exc:
                reasons.append(f"некорректный regex для заголовка '{hdr_name}': {exc}")

    body = str(fixture.get("body_snippet", ""))

    for sub in probe.get("required_body_substrings") or []:
        if str(sub) not in body:
            reasons.append(f"в body_snippet отсутствует обязательная подстрока {sub!r}")

    for pattern in probe.get("required_body_regex") or []:
        try:
            if re.search(str(pattern), body) is None:
                reasons.append(f"body_snippet не соответствует обязательному regex {pattern!r}")
        except re.error as exc:
            reasons.append(f"некорректный regex в required_body_regex: {exc}")

    for sub in probe.get("forbidden_body_substrings") or []:
        if str(sub) in body:
            reasons.append(f"в body_snippet обнаружена запрещённая подстрока {sub!r}")

    return len(reasons) == 0, reasons


def evaluate_whitebox_vex_status(vex: dict[str, Any], fixture: dict[str, Any]) -> tuple[str, list[str]]:
    """Execute whitebox_vex rules against a single ValkireWhiteboxFixture.

    Returns (status, decision_reasons) where status is one of:
      - 'VULNERABLE'
      - 'PATCHED'
      - 'NOT_APPLICABLE'
      - 'INSUFFICIENT_DATA'
    """
    if not isinstance(fixture, dict):
        return "INSUFFICIENT_DATA", ["whitebox-фикстура должна быть JSON-объектом"]

    vex_pkg = str(vex.get("package_name", "")).strip().lower()
    fix_pkg = str(fixture.get("package_name", "")).strip().lower()
    if not fix_pkg:
        return "INSUFFICIENT_DATA", ["отсутствует package_name в whitebox-фикстуре"]
    if fix_pkg != vex_pkg:
        return "NOT_APPLICABLE", [f"package_name='{fixture.get('package_name')}' не совпадает с '{vex.get('package_name')}'"]

    req_mod = vex.get("required_module")
    if req_mod:
        enabled_mods = {str(m).strip().lower() for m in (fixture.get("enabled_modules") or [])}
        if str(req_mod).strip().lower() not in enabled_mods:
            return "MITIGATED", [f"требуемый модуль '{req_mod}' не включён в enabled_modules"]

    config_flags = fixture.get("config_flags") or {}
    if isinstance(config_flags, dict):
        flags_lc = {str(k).strip().lower(): str(v).strip().lower() for k, v in config_flags.items()}
        for ctrl in vex.get("mitigating_controls") or []:
            ctrl_key = str(ctrl).strip().lower()
            if flags_lc.get(ctrl_key) in TRUTHY_FLAGS:
                return "PATCHED", [f"активна компенсирующая мера '{ctrl}'"]

    installed_raw = str(fixture.get("installed_version", "")).strip()
    if not installed_raw:
        return "INSUFFICIENT_DATA", ["отсутствует installed_version в whitebox-фикстуре"]

    status, reason = _evaluate_version_status(
        installed_raw,
        vex.get("fixed_versions") or [],
        vex.get("backport_versions") or {},
        version_scheme=vex.get("version_scheme"),
        distro=fixture.get("distro") or fixture.get("os"),
    )
    return status, [reason]


def evaluate_whitebox_vex(vex: dict[str, Any], fixture: dict[str, Any]) -> tuple[bool, list[str]]:
    """Backward-compatible boolean wrapper: returns (status == 'VULNERABLE', reasons)."""
    status, reasons = evaluate_whitebox_vex_status(vex, fixture)
    return (status == "VULNERABLE"), reasons


def _lint_safety(safety: Any) -> list[str]:
    errors: list[str] = []
    if safety is None:
        return ["секция safety обязательна по контракту valkire.rule.v1"]
    if not isinstance(safety, dict):
        return ["safety должен быть JSON-объектом"]
    if safety.get("non_destructive") is not True:
        errors.append("safety.non_destructive должен быть равен true")
    if safety.get("forbid_body_payload") is not True:
        errors.append("safety.forbid_body_payload должен быть равен true")
    if safety.get("waf_bypass_forbidden") is not True:
        errors.append("safety.waf_bypass_forbidden должен быть равен true")
    max_req = safety.get("max_requests", 1)
    if not isinstance(max_req, int) or isinstance(max_req, bool) or not (1 <= max_req <= 3):
        errors.append(f"safety.max_requests должен быть целым числом от 1 до 3 (получено: {max_req!r})")
    rps = safety.get("rate_limit_rps", 2.0)
    if not isinstance(rps, (int, float)) or isinstance(rps, bool) or not (0.0 < float(rps) <= 5.0):
        errors.append(f"safety.rate_limit_rps должен быть в диапазоне (0, 5.0] (получено: {rps!r})")
    methods = safety.get("allowed_methods")
    if methods is not None:
        if not isinstance(methods, list) or not methods:
            errors.append("safety.allowed_methods должен быть непустым списком")
        else:
            bad = [m for m in methods if str(m).upper() not in ALLOWED_METHODS]
            if bad:
                errors.append(f"safety.allowed_methods содержит запрещённые методы: {bad}")
    return errors


def lint_rule(path: Path) -> tuple[list[str], list[str]]:
    """Validate rule schema, safety contract, and execute paired fixtures.

    Returns (errors, fixture_trace).
    """
    errors: list[str] = []
    trace: list[str] = []

    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:
        return [f"Некорректный JSON: {exc}"], trace

    if not isinstance(data, dict):
        return ["Корневой элемент правила должен быть JSON-объектом"], trace

    if data.get("schema_version") != "valkire.rule.v1":
        errors.append("schema_version должен быть равен 'valkire.rule.v1'")

    rule_id = data.get("rule_id", "")
    if not isinstance(rule_id, str) or not RULE_ID_RE.match(rule_id):
        errors.append(f"rule_id '{rule_id}' не соответствует шаблону ^VLK-[A-Z0-9-]{{4,48}}$")

    ids = data.get("identifiers") or {}
    bdu_id = ids.get("bdu_id", "") if isinstance(ids, dict) else ""
    if not isinstance(bdu_id, str) or not BDU_RE.match(bdu_id):
        errors.append(f"identifiers.bdu_id '{bdu_id}' не соответствует формату BDU:YYYY-NNNNN")

    meta = data.get("meta") or {}
    if not isinstance(meta, dict):
        errors.append("meta должен быть JSON-объектом")
        meta = {}
    if meta.get("severity_fstec") not in ALLOWED_SEVERITY:
        errors.append(f"Недопустимая критичность severity_fstec: {meta.get('severity_fstec')}")
    if meta.get("has_exploit") not in ALLOWED_EXPLOIT:
        errors.append(f"has_exploit должен быть одним из {sorted(ALLOWED_EXPLOIT)}")
    mode = meta.get("validation_mode")
    if mode not in ALLOWED_MODES:
        errors.append(f"Недопустимый validation_mode: {mode}")
    if not meta.get("sources"):
        errors.append("meta.sources должен содержать хотя бы одну официальную ссылку")

    errors.extend(_lint_safety(data.get("safety")))

    probe = data.get("external_probe")
    vex = data.get("whitebox_vex")
    fixtures = data.get("fixtures") or {}
    if not isinstance(fixtures, dict):
        errors.append("fixtures должен быть JSON-объектом")
        fixtures = {}

    if probe is None and vex is None and mode != "manual_review_only":
        errors.append("Правило должно содержать external_probe и/или whitebox_vex")

    if probe is not None:
        if not isinstance(probe, dict):
            errors.append("external_probe должен быть JSON-объектом")
        else:
            method = str(probe.get("method", "")).upper()
            if method not in ALLOWED_METHODS:
                errors.append(
                    f"Запрещённый HTTP-метод '{method}': разрешены только {sorted(ALLOWED_METHODS)}"
                )
            safety_obj = data.get("safety")
            if isinstance(safety_obj, dict) and isinstance(safety_obj.get("allowed_methods"), list):
                declared_methods = {str(m).upper() for m in safety_obj["allowed_methods"]}
                if method and method not in declared_methods:
                    errors.append(
                        f"external_probe.method='{method}' не разрешён в safety.allowed_methods={sorted(declared_methods)}"
                    )
            req_path = str(probe.get("path", ""))
            if not req_path.startswith("/"):
                errors.append("external_probe.path должен начинаться с '/'")
            for bad in FORBIDDEN_PATH_TOKENS:
                if bad in req_path.lower():
                    errors.append(f"Обнаружен запрещённый фрагмент '{bad}' в external_probe.path")

            codes = probe.get("expected_status_codes")
            if not isinstance(codes, list) or not codes or not all(
                isinstance(c, int) and not isinstance(c, bool) and 100 <= c <= 599 for c in codes
            ):
                errors.append("external_probe.expected_status_codes должен быть непустым списком HTTP-кодов (100..599)")

            req_hdrs = probe.get("required_header_regex") or {}
            if not isinstance(req_hdrs, dict):
                errors.append("external_probe.required_header_regex должен быть JSON-объектом")
            else:
                for hdr, pattern in req_hdrs.items():
                    try:
                        re.compile(str(pattern))
                    except re.error as exc:
                        errors.append(f"Некорректный regex в required_header_regex['{hdr}']: {exc}")

            req_body_rx = probe.get("required_body_regex")
            if req_body_rx is not None:
                if not isinstance(req_body_rx, list):
                    errors.append("external_probe.required_body_regex должен быть списком regex-строк")
                else:
                    for pattern in req_body_rx:
                        try:
                            re.compile(str(pattern))
                        except re.error as exc:
                            errors.append(f"Некорректный regex в required_body_regex: {exc}")

            vuln_ext = fixtures.get("vulnerable_external")
            patch_ext = fixtures.get("patched_external")
            if not vuln_ext or not patch_ext:
                errors.append(
                    "Для external_probe обязательны фикстуры vulnerable_external и patched_external"
                )
            else:
                v_match, v_reasons = evaluate_external_probe(probe, vuln_ext)
                if not v_match:
                    errors.append(
                        "Исполнение фикстуры vulnerable_external не подтвердило уязвимость: "
                        + "; ".join(v_reasons)
                    )
                else:
                    trace.append("external/vulnerable_external -> MATCH (уязвимость подтверждена)")

                p_match, p_reasons = evaluate_external_probe(probe, patch_ext)
                if p_match:
                    errors.append(
                        "Исполнение фикстуры patched_external дало ложное срабатывание (false positive): "
                        "probe сработал на исправленной цели"
                    )
                else:
                    trace.append(
                        "external/patched_external -> NO MATCH (исправлено: "
                        + "; ".join(p_reasons)
                        + ")"
                    )

    if vex is not None:
        if not isinstance(vex, dict):
            errors.append("whitebox_vex должен быть JSON-объектом")
        else:
            if not vex.get("package_name"):
                errors.append("whitebox_vex.package_name обязателен")
            if not vex.get("fixed_versions") and not vex.get("backport_versions"):
                errors.append("whitebox_vex должен задавать fixed_versions или backport_versions")

            v_scheme = vex.get("version_scheme")
            if v_scheme is not None and str(v_scheme).strip().lower() not in VALID_SCHEMES:
                errors.append(
                    f"whitebox_vex.version_scheme='{v_scheme}' недопустим (допустимо: {list(VALID_SCHEMES)})"
                )

            for fv in vex.get("fixed_versions") or []:
                ok_fv, err_fv = _is_valid_package_version(str(fv))
                if not ok_fv:
                    errors.append(f"[E_VERSION_FORMAT] whitebox_vex.fixed_versions содержит невалидную версию: {err_fv}")

            bp_map = vex.get("backport_versions") or {}
            if isinstance(bp_map, dict):
                for bp_distro, bp_list in bp_map.items():
                    if isinstance(bp_list, list):
                        for bv in bp_list:
                            ok_bv, err_bv = _is_valid_package_version(str(bv))
                            if not ok_bv:
                                errors.append(
                                    f"[E_VERSION_FORMAT] whitebox_vex.backport_versions['{bp_distro}'] содержит невалидную версию: {err_bv}"
                                )

            vuln_wb = fixtures.get("vulnerable_whitebox")
            patch_wb = fixtures.get("patched_whitebox")
            if not vuln_wb or not patch_wb:
                errors.append(
                    "Для whitebox_vex обязательны фикстуры vulnerable_whitebox и patched_whitebox"
                )
            else:
                v_status, v_reasons = evaluate_whitebox_vex_status(vex, vuln_wb)
                if v_status != "VULNERABLE":
                    errors.append(
                        f"Исполнение фикстуры vulnerable_whitebox не подтвердило уязвимость ({v_status}): "
                        + "; ".join(v_reasons)
                    )
                else:
                    trace.append(
                        "whitebox/vulnerable_whitebox -> VULNERABLE ("
                        + "; ".join(v_reasons)
                        + ")"
                    )

                p_status, p_reasons = evaluate_whitebox_vex_status(vex, patch_wb)
                if p_status == "VULNERABLE":
                    errors.append(
                        "Исполнение фикстуры patched_whitebox дало ложное срабатывание (false positive): "
                        + "; ".join(p_reasons)
                    )
                elif p_status not in ("PATCHED", "MITIGATED"):
                    errors.append(
                        f"Исполнение фикстуры patched_whitebox не подтвердило исправление ({p_status}): "
                        + "; ".join(p_reasons)
                    )
                else:
                    trace.append(
                        f"whitebox/patched_whitebox -> {p_status} ("
                        + "; ".join(p_reasons)
                        + ")"
                    )

    retest = data.get("retest_2mr") or {}
    if not isinstance(retest, dict) or not retest.get("closure_criteria"):
        errors.append("retest_2mr.closure_criteria обязателен")

    return errors, trace


def main(argv: list[str]) -> int:
    args = argv[1:]
    verbose = False
    paths: list[str] = []
    for a in args:
        if a in ("-v", "--verbose"):
            verbose = True
        elif a in ("-V", "--version"):
            print(f"valkire_lint.py {LINTER_VERSION}")
            return 0
        else:
            paths.append(a)

    if not paths:
        print("Использование: python3 tools/valkire_lint.py [-v|--verbose] <файл_или_каталог>")
        return 2

    files: list[Path] = []
    for raw_target in paths:
        target = Path(raw_target)
        if target.is_dir():
            files.extend(sorted(target.glob("*.valkire.json")))
        elif target.is_file():
            files.append(target)
        else:
            print(f"Путь не найден: {target}")
            return 1

    if not files:
        print(f"Файлы *.valkire.json не найдены в {paths}")
        return 1

    failed = 0
    for fp in files:
        errs, trace = lint_rule(fp)
        if errs:
            failed += 1
            print(f"[FAIL] {fp.name}")
            for e in errs:
                print(f"       - {e}")
        else:
            print(f"[PASS] {fp.name} ({len(trace)} fixtures executed)")
            if verbose:
                for line in trace:
                    print(f"       * {line}")

    print(f"\nПроверено правил: {len(files)} | PASS: {len(files) - failed} | FAIL: {failed}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
