# История версий VALKIRE Standard

## [1.0.3] — 2026-12-16

### Исправлено и усилено
- **Исполнение парных фикстур в линтере (`tools/valkire_lint.py` v1.1.0):** консольный линтер теперь реально исполняет `external_probe` на `vulnerable_external` / `patched_external` и `whitebox_vex` на `vulnerable_whitebox` / `patched_whitebox` (включая `required_module`, `mitigating_controls`, бэкпорты РФ-ОС и мульти-веточные `fixed_versions`), отклоняя ложные срабатывания (false positive).
- **Обязательная секция `safety`:** поле `safety` добавлено в `required` в `spec/valkire-rule-v1.schema.json`, во все 5 эталонных правил `examples/rules/*.valkire.json`, и проверяется в `tools/valkire_lint.py` (включая лимиты `max_requests`, `rate_limit_rps` и соответствие `external_probe.method` списку `safety.allowed_methods`).
- **Тесты линтера:** добавлен набор из 16 unit-, мутационных и CLI-тестов `tools/test_valkire_lint.py` (stdlib `unittest`).
- **Раскрытие роли ИИ (A2H):** добавлен документ `AI_DISCLOSURE.md`.

## [1.0.2] — 2026-12-16

### Добавлено
- Опубликовано официальное PDF-издание стандарта `VALKIRE_Standard_v1_0.pdf` (6 стр.).
- Исправлен `CITATION.cff` (CFF 1.2.0) и зафиксирован постоянный архив на CERN / Zenodo: DOI `10.5281/zenodo.25276660`.

## [1.0.0] — 2026-12-12

### Добавлено
- Официальная JSON Schema `valkire.rule.v1` (`spec/valkire-rule-v1.schema.json`), включая опциональный блок `provenance`.
- 5 эталонных правил по реальным карточкам БДУ ФСТЭК (`has_exploit=true`) с парными фикстурами `vulnerable` / `patched`.
- Автономный CLI-линтер `tools/valkire_lint.py` и GitHub Actions CI.
- Комплект лицензий (`Apache 2.0`, `CC BY 4.0`, `NOTICE`, `TRADEMARKS.md`, `COMMERCIAL_EULA_SUMMARY.md`, `SECURITY.md`, `CITATION.cff`).
