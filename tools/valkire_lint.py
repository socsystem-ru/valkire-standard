#!/usr/bin/env python3
"""Open-source schema and safety linter for VALKIRE Standard v1 (.valkire.json).

Zero external dependencies (Python 3.10+ stdlib only).
License: Apache-2.0 (Copyright 2026 SOCSystem, https://socsystem.ru).
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

ALLOWED_METHODS = {"GET", "HEAD", "OPTIONS"}
ALLOWED_MODES = {
    "safe_check_and_vex",
    "safe_check_only",
    "whitebox_vex_only",
    "manual_review_only",
}
ALLOWED_SEVERITY = {"low", "medium", "high", "critical"}
ALLOWED_EXPLOIT = {"true", "false", "unknown"}
BDU_RE = re.compile(r"^BDU:\d{4}-\d{4,6}$")
FORBIDDEN_PATH_TOKENS = ("..", ";", "|", "`", "$(", "${", "<script", "'", "\"")


def lint_rule(path: Path) -> list[str]:
    errors: list[str] = []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:
        return [f"Некорректный JSON: {exc}"]

    if data.get("schema_version") != "valkire.rule.v1":
        errors.append("schema_version должен быть равен 'valkire.rule.v1'")

    rule_id = data.get("rule_id", "")
    if not isinstance(rule_id, str) or not rule_id.startswith("VLK-"):
        errors.append("rule_id должен начинаться с 'VLK-'")

    ids = data.get("identifiers") or {}
    bdu_id = ids.get("bdu_id", "")
    if not isinstance(bdu_id, str) or not BDU_RE.match(bdu_id):
        errors.append(f"identifiers.bdu_id '{bdu_id}' не соответствует формату BDU:YYYY-NNNNN")

    meta = data.get("meta") or {}
    if meta.get("severity_fstec") not in ALLOWED_SEVERITY:
        errors.append(f"Недопустимая критичность severity_fstec: {meta.get('severity_fstec')}")
    if meta.get("has_exploit") not in ALLOWED_EXPLOIT:
        errors.append(f"has_exploit должен быть одним из {sorted(ALLOWED_EXPLOIT)}")
    if meta.get("validation_mode") not in ALLOWED_MODES:
        errors.append(f"Недопустимый validation_mode: {meta.get('validation_mode')}")
    if not meta.get("sources"):
        errors.append("meta.sources должен содержать хотя бы одну официальную ссылку")

    probe = data.get("external_probe")
    vex = data.get("whitebox_vex")
    fixtures = data.get("fixtures") or {}

    if probe is None and vex is None:
        errors.append("Правило должно содержать external_probe и/или whitebox_vex")

    if probe is not None:
        method = str(probe.get("method", "")).upper()
        if method not in ALLOWED_METHODS:
            errors.append(f"Запрещённый HTTP-метод '{method}': разрешены только {sorted(ALLOWED_METHODS)}")
        req_path = str(probe.get("path", ""))
        if not req_path.startswith("/"):
            errors.append("external_probe.path должен начинаться с '/'")
        for bad in FORBIDDEN_PATH_TOKENS:
            if bad in req_path.lower():
                errors.append(f"Обнаружен запрещённый фрагмент '{bad}' в external_probe.path")
        if not fixtures.get("vulnerable_external") or not fixtures.get("patched_external"):
            errors.append("Для external_probe обязательны фикстуры vulnerable_external и patched_external")

    if vex is not None:
        if not vex.get("package_name"):
            errors.append("whitebox_vex.package_name обязателен")
        if not vex.get("fixed_versions") and not vex.get("backport_versions"):
            errors.append("whitebox_vex должен задавать fixed_versions или backport_versions")
        if not fixtures.get("vulnerable_whitebox") or not fixtures.get("patched_whitebox"):
            errors.append("Для whitebox_vex обязательны фикстуры vulnerable_whitebox и patched_whitebox")

    retest = data.get("retest_2mr") or {}
    if not retest.get("closure_criteria"):
        errors.append("retest_2mr.closure_criteria обязателен")

    return errors


def main(argv: list[str]) -> int:
    if len(argv) < 2:
        print("Использование: python3 tools/valkire_lint.py <файл_или_каталог>")
        return 2

    target = Path(argv[1])
    files = sorted(target.glob("*.valkire.json")) if target.is_dir() else [target]
    if not files:
        print(f"Файлы *.valkire.json не найдены в {target}")
        return 1

    failed = 0
    for fp in files:
        errs = lint_rule(fp)
        if errs:
            failed += 1
            print(f"[FAIL] {fp.name}")
            for e in errs:
                print(f"       - {e}")
        else:
            print(f"[PASS] {fp.name}")

    print(f"\nПроверено правил: {len(files)} | PASS: {len(files) - failed} | FAIL: {failed}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
