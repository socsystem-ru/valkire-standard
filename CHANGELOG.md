## [1.3.1] — 2026-12-27

### Added
- **T1 (Single source of truth):** Unified version status evaluation in `tools/version_utils.py` (`evaluate_version_status`, `is_version_patched`, `is_fixed`), invoked directly by `tools/valkire_lint.py` (`LINTER_VERSION = "1.3.1"`). Fail-closed same-branch maximum selection guarantees identical verdicts across linter and library and full order invariance.
- **T2 (Permutation invariance test):** Property-based test `test_fixed_versions_order_invariance` in `tools/test_evr_comparator.py` covering all permutations (or 20 seeded random permutations with `seed=42`) across canonical rules and `conformance/evr_vectors.json`.
- **T3 (Strict version format validation):** `is_valid_package_version` now rejects UUIDs, 40-hex Git SHAs, empty strings, and non-digit words (`publication`, etc.); linter emits explicit `[E_VERSION_FORMAT]` diagnostic code. Verified against `corpus-sample-100.zip` (96 PASS / 4 FAIL).
- **T4 (`insufficient_data` outcome):** Added `insufficient_data` to `spec/valkire-result-v1.schema.json` and `tools/valkire2vex.py` (`CONVERTER_VERSION = "1.3.1"`), mapped to `under_investigation` (OpenVEX) and `in_triage` (CycloneDX) — never `fixed`/`not_affected`.
- **T5 (CI & clean-env hygiene):** Added `.gitignore` (excluding `.pytest_cache/`, `__pycache__/`, `*.pyc`); all tests pass under both stdlib `unittest` and `pytest` with zero external dependencies.
- **T6 (Release hygiene):** Preserved `rule_sha3_256` in OpenVEX `status_notes` and CycloneDX `analysis.detail`, regenerated `examples/results/example.openvex.json` and `example.cdx.json` with valid SHA3-256 hashes, kept `CITATION.cff` at `cff-version: 1.2.0` (`version: "1.3.1"`), and removed 4 broken local links in `README.md`.

## [1.3.0] — 2026-12-24

> Внутренняя редакция: на GitHub релиз не создавался, публично включена в v1.3.1.

### Added
- Explicit EVR version comparison in `tools/version_utils.py` and `tools/valkire_lint.py` (`LINTER_VERSION = "1.3.0"`):
  - `dpkg`: Debian Policy §5.6.12 (Astra Linux, Debian, Ubuntu), including `~` pre-release and epoch semantics.
  - `rpm`: `rpmvercmp` (RED OS, ALT Linux, ROSA, EL), including `~` and `^` semantics.
  - `generic`: pre-release (`-alpha`, `-beta`, `-rc`) and letter-aware (`1.0.1e` < `1.0.1f`) comparison.
- Optional `whitebox_vex.version_scheme` (`"dpkg" | "rpm" | "generic"`) in `spec/valkire-rule-v1.schema.json` (100% backward-compatible with v1.0–v1.2 rules).
- Golden test vectors in `tools/test_evr_comparator.py` with automated cross-check against system `dpkg --compare-versions`.

## [1.2.0] - 2026-12-19

### Added
- `tools/version_utils.py` and `tools/test_version_utils.py`: isolated stdlib-only version comparison module with unit tests for Debian epoch, Astra Linux, RED OS, ALT Linux, and multi-branch LTS.
- `examples/templates/minimal_whitebox.valkire.json` and `examples/templates/hybrid_safe_check.valkire.json`: ready-to-use validated rule templates.
- `CONTRIBUTING.md`: contributor quickstart, PR checklist, and `backport_versions` guide.
- `.github/actions/valkire-lint/action.yml`: reusable composite GitHub Action for rule validation.

### Changed
- `spec/valkire-rule-v1.schema.json`: added `$schema` and `$id`, enforced `safety` and `fixtures` in top-level `required`.
- `tools/valkire_lint.py`: bumped `LINTER_VERSION` to `1.2.0` and delegated version parsing/comparison to `version_utils.py`.

# История версий VALKIRE Standard

## [1.1.0] — 2026-12-17

### Добавлено (Interoperability: OpenVEX v0.2.0 и CycloneDX 1.5 VEX)
- **Схема результата прогона `valkire.result.v1` (`spec/valkire-result-v1.schema.json`):** формализованы 7 вердиктов (включая выделенный `fixed_by_backport`), строгая проверка `preconditions[]` / `controls[]`, `product_purl`, `checked_at` и синхронизированный с `valkire.rule.v1` паттерн `rule_id` (`^VLK-[A-Z0-9-]{4,48}$`).
- **Эталонный конвертер `tools/valkire2vex.py` (v1.2.1, stdlib only):** проверка контракта (`--check-only`) и детерминированная конвертация `valkire.result.v1` в **OpenVEX v0.2.0** (`products[].identifiers.purl`, `action_statement_timestamp`, `impact_statement`) и **CycloneDX 1.5 VEX** (`serialNumber`, `metadata.tools`, `firstIssued`/`lastUpdated`). Поддерживаются флаги `--backport-as {fixed,not_affected}` и `--timestamp`.
- **Набор тестов `tools/test_valkire2vex.py`:** 19 unit-, негативных, мутационных и end-to-end CLI-тестов (всего в репозитории 37 тестов).
- **Документация, PDF и эталонные примеры:** `docs/INTEROPERABILITY.md` (Раздел 10), обновлённое PDF-издание `VALKIRE_Standard_v1_0.pdf` (редакция `1.1.0`) и согласованные примеры `examples/results/example.{result,openvex,cdx}.json` на базе канонического правила `VLK-BDU-2024-04914` (OpenSSH backport).
- **10 эталонных правил БДУ ФСТЭК (`examples/rules/`):** расширена коллекция канонических карточек (добавлены Apache HTTP Server `mod_rewrite` `BDU:2024-04936`, PostgreSQL `libpq5` `BDU:2025-01601`, OpenSSL 3.x `BDU:2026-00890`, Redis Lua `BDU:2025-12820` и Grafana SCIM `BDU:2025-14561` с реальными бэкпортами Astra Linux SE, РЕД ОС 8 и Альт 10; всего 10 правил, 28 исполняемых фикстур).
- **CI (`.github/workflows/validate-rules.yml`):** автопрогон 37 тестов, линтера на 10 эталонных правилах и воспроизводимая smoke-проверка `diff` эталонных OpenVEX / CycloneDX документов.

## [1.0.3] — 2026-12-16

> Релиз на GitHub не создавался; изменения включены в публичный релиз v1.1.0.

### Исправлено и усилено
- **Исполнение парных фикстур в линтере (`tools/valkire_lint.py` v1.1.0):** консольный линтер исполняет `external_probe` (включая `required_body_regex`) на `vulnerable_external` / `patched_external` и `whitebox_vex` на `vulnerable_whitebox` / `patched_whitebox`, отклоняя ложные срабатывания (false positive).
- **Устранены ложные срабатывания в эталонных правилах:** добавлено поле `required_body_regex` в `ValkireExternalProbe`; правило Confluence (`BDU:2023-06364`) переведено на точный диапазон уязвимых версий (устранён false positive на `8.5.3+` и `8.6.0+`); в правиле FortiOS (`BDU:2024-01125`) убран неверсионированный паттерн `xxxxxxxx-xxxxx` (устранён false positive на `7.4.4+`); усилены границы regex в правилах Jenkins и 1С-Битрикс.
- **Обязательная секция `safety`:** поле `safety` добавлено в `required` в `spec/valkire-rule-v1.schema.json`, во все 5 эталонных правил и проверяется в `tools/valkire_lint.py`.
- **Тесты линтера:** добавлен набор из 18 unit-, мутационных и регрессионных тестов `tools/test_valkire_lint.py` (stdlib `unittest`).
- **Синхронизация версий и A2H:** версия `1.0.3` синхронизирована в `CITATION.cff`, `CHANGELOG.md` и `VALKIRE_Standard_v1_0.pdf`; добавлен документ `AI_DISCLOSURE.md`.

## [1.0.2] — 2026-12-16

### Добавлено
- Опубликовано официальное PDF-издание стандарта `VALKIRE_Standard_v1_0.pdf` (6 стр.).
- Исправлен `CITATION.cff` (CFF 1.2.0) и зафиксирован постоянный архив на CERN / Zenodo: DOI `10.5281/zenodo.25276660`.

## [1.0.1] — 2026-12-16

### Добавлено
- Официальное PDF-издание спецификации (`VALKIRE_Standard_v1_0.pdf`, VALKIRE-STD-001) и метаданные цитирования (`CITATION.cff`).

## [1.0.0] — 2026-12-12

### Добавлено
- Официальная JSON Schema `valkire.rule.v1` (`spec/valkire-rule-v1.schema.json`), включая опциональный блок `provenance`.
- 5 эталонных правил по реальным карточкам БДУ ФСТЭК (`has_exploit=true`) с парными фикстурами `vulnerable` / `patched`.
- Автономный CLI-линтер `tools/valkire_lint.py` и GitHub Actions CI.
- Комплект лицензий (`Apache 2.0`, `CC BY 4.0`, `NOTICE`, `TRADEMARKS.md`, `COMMERCIAL_EULA_SUMMARY.md`, `SECURITY.md`, `CITATION.cff`).
