# Раздел 10. Совместимость (Interoperability): OpenVEX v0.2.0 и CycloneDX 1.5 VEX

Стандарт VALKIRE не заменяет существующие форматы обмена VEX-утверждениями. Правило `valkire.rule.v1` описывает воспроизводимую безопасную проверку и парные фикстуры, а результат выполнения правила (`valkire.result.v1`, см. `spec/valkire-result-v1.schema.json`) детерминированно преобразуется в документы [OpenVEX v0.2.0](https://github.com/openvex/spec/blob/v0.2.0/OPENVEX-SPEC.md) и [CycloneDX 1.5 VEX](https://cyclonedx.org/schema/bom-1.5.schema.json) эталонной утилитой `tools/valkire2vex.py` (Python 3.10+, только стандартная библиотека).

## 10.1. Маппинг вердиктов `valkire.result.v1`

| Вердикт VALKIRE (`valkire.result.v1`) | OpenVEX v0.2.0 `status` | OpenVEX `justification` | CycloneDX 1.5 `analysis.state` | CycloneDX `analysis.justification` | Обязательные поля результата |
|---|---|---|---|---|---|
| `confirmed_direct_exploitable` | `affected` | — | `exploitable` | — | `rule_id`, `product_purl`, `checked_at` |
| `confirmed_vulnerable_config_conditional` | `affected` | — | `exploitable` | — | `preconditions[]` (минимум 1 запись) |
| `fixed_by_backport` | `fixed` (или `not_affected` при `--backport-as not_affected`) | — (или `vulnerable_code_not_present`) | `resolved` (или `not_affected`) | — (или `code_not_present`) | `rule_id`, `product_purl`, `checked_at` (`installed_version` рекомендуется) |
| `not_affected` | `not_affected` | `vulnerable_code_not_present` | `not_affected` | `code_not_present` | `rule_id`, `product_purl`, `checked_at` |
| `component_not_present` | `not_affected` | `component_not_present` | `not_affected` | `code_not_present` | `rule_id`, `product_purl`, `checked_at` |
| `blocked_by_control` | `not_affected` | `inline_mitigations_already_exist` | `not_affected` | `protected_by_mitigating_control` | `controls[]` (минимум 1 запись) |
| `manual_review` | `under_investigation` | — | `in_triage` | — | `rule_id`, `product_purl`, `checked_at` |

### Обоснование отдельного вердикта `fixed_by_backport`

В дистрибутивах Linux с длительным циклом поддержки (Astra Linux, РЕД ОС, Debian, Ubuntu, RHEL и др.) исправления безопасности часто переносятся бэкпортом без повышения upstream-версии (например, `openssh-server 1:9.2p1-2+deb12u3` для CVE-2024-6387 / BDU:2024-04914). Выделение `fixed_by_backport` позволяет сохранять подтверждённый факт исправления патчем дистрибутива отдельно от общего `not_affected`.

По умолчанию `fixed_by_backport` отображается в OpenVEX `fixed` и CycloneDX `resolved`. Поскольку различные потребители VEX-документов (сканеры уязвимостей, платформы управления уязвимостями, CI-гейты) могут по-разному интерпретировать статус `fixed` относительно `not_affected`, эталонный конвертер поддерживает опцию `--backport-as not_affected`. При её использовании исходный вердикт `fixed_by_backport` и версия `installed_version` сохраняются в `status_notes` / `impact_statement` (OpenVEX) и `analysis.detail` (CycloneDX).

## 10.2. Идентификаторы продуктов и уязвимостей

- **Продукт:** передаётся через Package URL (`product_purl`, формат `pkg:<type>/...`). В OpenVEX v0.2.0 записывается в `products[].@id` и `products[].identifiers.purl`. В CycloneDX 1.5 записывается в `vulnerabilities[].affects[].ref`.
- **Уязвимость:** основным идентификатором (`vulnerability.name` / `vulnerabilities[].id`) выступает первый CVE из `identifiers.cve_ids` правила, а идентификатор БДУ ФСТЭК (`identifiers.bdu_id`) добавляется в `vulnerability.aliases`. Если у карточки БДУ нет сопоставленного CVE, основным идентификатором становится `bdu_id` (с источником `FSTEC BDU` в CycloneDX).
- **Доказательная связка:** идентификатор правила (`valkire_rule=...`), исходный вердикт (`verdict=...`) и контрольная сумма пакета свидетельств (`evidence_sha3_256=...`) сохраняются в `status_notes` (OpenVEX) и `analysis.detail` (CycloneDX).

## 10.3. Примеры использования эталонного конвертера `tools/valkire2vex.py`

Проверка контракта `valkire.result.v1`:

```bash
python3 tools/valkire2vex.py \
  --results examples/results/example.result.json \
  --check-only
```

Конвертация в OpenVEX v0.2.0:

```bash
python3 tools/valkire2vex.py \
  --results examples/results/example.result.json \
  --rules examples/rules \
  --format openvex \
  -o examples/results/example.openvex.json
```

Конвертация в CycloneDX 1.5 VEX:

```bash
python3 tools/valkire2vex.py \
  --results examples/results/example.result.json \
  --rules examples/rules \
  --format cyclonedx \
  -o examples/results/example.cdx.json
```

Дополнительные параметры CLI:
- `--backport-as {fixed,not_affected}` — режим отображения вердикта `fixed_by_backport` (по умолчанию `fixed`).
- `--timestamp <RFC3339>` — фиксация метки времени документа для детерминированных `@id` (OpenVEX) и `serialNumber` (CycloneDX) в воспроизводимых сборках.

## 10.4. Замечание об интеграции с внешними VEX-потребителями

Сгенерированные документы соответствуют форматам OpenVEX v0.2.0 и CycloneDX 1.5 VEX и предназначены для передачи в совместимые сканеры уязвимостей и системы управления уязвимостями (VM/SBOM-платформы), поддерживающие импорт VEX. Конкретные правила сопоставления Package URL (`purl`, включая квалификаторы архитектуры и дистрибутива) и политика обработки статусов `fixed` / `not_affected` определяются реализацией и настройками принимающей системы.

---

Контакты и обратная связь: `info@socsystem.ru` · Репозиторий стандарта: `https://github.com/socsystem-ru/valkire-standard`
