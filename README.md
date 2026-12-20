# VALKIRE Standard v1 (`valkire.rule.v1` / `valkire.result.v1`)

[![CI: paired fixtures pass](https://github.com/socsystem-ru/valkire-standard/actions/workflows/validate-rules.yml/badge.svg)](https://github.com/socsystem-ru/valkire-standard/actions/workflows/validate-rules.yml)
[![Standard](https://img.shields.io/badge/standard-valkire.rule.v1%20%7C%20v1.2.0-38bdf8)](#)
[![Code License](https://img.shields.io/badge/code%20license-Apache%202.0-22c55e)](LICENSE)
[![Spec License](https://img.shields.io/badge/spec%20license-CC%20BY%204.0-8b5cf6)](LICENSE-SPEC.md)
[![BDU FSTEC](https://img.shields.io/badge/focus-BDU%20FSTEC%20%2B%20OpenVEX%20%2B%20CycloneDX-0d9488)](#)
[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25276660.svg)](https://doi.org/10.5281/zenodo.25276660)

**VALKIRE Standard v1** (Validated Attack-surface & Live Knowledge-driven Intelligence for Risk Evidence) — открытый формат описаний **неразрушающих защитных проверок уязвимостей** для российской практики ИБ (БДУ ФСТЭК России, OpenVEX v0.2.0, CycloneDX 1.5 VEX, бэкпорты Astra Linux SE / РЕД ОС / Альт / Debian).

Не является нормативным документом или официальным стандартом ФСТЭК России; предназначена для машиночитаемой работы с открытыми карточками БДУ ФСТЭК, CVE/KEV, OpenVEX и CycloneDX VEX.

> **Принцип стандарта:** правило `.valkire.json` читается инженером глазами за 30 секунд и архитектурно не может нанести ущерб промышленной инфраструктуре. В формате разрешены только безопасные методы (`GET`, `HEAD`, `OPTIONS`) и анализ версий/бэкпортов через White-box VEX.
>
> **Ни одно правило не принимается на слово** — каждое правило проходит схему, линтер и парные фикстуры в CI. Роли ИИ и человека: [AI_DISCLOSURE.md](AI_DISCLOSURE.md) · Руководство контрибьютора: [CONTRIBUTING.md](CONTRIBUTING.md)

## Быстрый старт (одной командой, Python 3.10+, 0 зависимостей)

Клонирование репозитория и запуск эталонного линтера с исполнением всех 28 парных фикстур на 10 канонических правилах:

```bash
git clone https://github.com/socsystem-ru/valkire-standard.git && cd valkire-standard && python3 tools/valkire_lint.py examples/rules/
```

Ожидаемый результат: `Проверено правил: 10 | PASS: 10 | FAIL: 0`.

### Проверка VEX-конвертера и полный набор тестов (43 теста)

```bash
python3 tools/valkire2vex.py --results examples/results/example.result.json --check-only
python3 tools/valkire2vex.py --results examples/results/example.result.json --rules examples/rules --format openvex
python3 -m unittest discover -s tools -p "test_*.py" -v
```

## Зачем открытый стандарт, если уже есть Nuclei и коммерческие сканеры

| Критерий | Атакующие шаблоны (Nuclei и аналоги) | VALKIRE Standard v1 (`valkire.rule.v1`) |
|---|---|---|
| Назначение | Пентест, bug bounty, активная эксплуатация | **Защитная валидация** на промышленном контуре (без риска простоя) |
| Опора на БДУ ФСТЭК | Отсутствует или вторична | **Первичная основа** (`BDU:YYYY-NNNNN` + тристейт `has_exploit`) |
| Отечественные ОС (Astra / РЕД ОС / Альт) | Частые ложные тревоги из-за бэкпортов | Встроенная таблица `backport_versions` и учёт компенсирующих мер (VEX) |
| Защита от поломки прода | Нет жёстких ограничений на POST/payload | **Жёсткий запрет** на `POST/PUT/DELETE` и разрушающие нагрузки в схеме |
| Встроенные автотесты | Нет в самом правиле | Обязательные исполняемые фикстуры `vulnerable` и `patched` внутри файла |
| Совместимость с VEX | Отсутствует | Детерминированный экспорт в **OpenVEX v0.2.0** и **CycloneDX 1.5 VEX** |

## Структура репозитория

- `spec/valkire-rule-v1.schema.json` — официальная JSON Schema формата правил `valkire.rule.v1`.
- `spec/valkire-result-v1.schema.json` — официальная JSON Schema результатов валидации `valkire.result.v1` (7 вердиктов, включая `fixed_by_backport`).
- `examples/rules/` — **10 канонических правил** по реальным карточкам БДУ ФСТЭК (28 исполняемых фикстур `vulnerable` / `patched`):
  - `BDU:2024-04914` (`CVE-2024-6387`) — OpenSSH `regreSSHion` (`whitebox_vex_only`, бэкпорты **Astra Linux SE 1.8**, **РЕД ОС**, Debian)
  - `BDU:2024-04936` (`CVE-2024-38475`) — Apache HTTP Server `mod_rewrite` (`safe_check_and_vex`, `HEAD /` + `required_module` + бэкпорты **Astra Linux SE**, **Альт 10**, Debian)
  - `BDU:2025-01601` (`CVE-2025-1094`) — PostgreSQL `libpq5` (`whitebox_vex_only`, бэкпорты **Astra Linux SE**, **Альт 10**, Debian)
  - `BDU:2026-00890` (`CVE-2025-15467`) — OpenSSL 3.x CMS (`whitebox_vex_only`, бэкпорты **Astra Linux SE 1.8**, **РЕД ОС 8**, Debian)
  - `BDU:2025-12820` (`CVE-2025-46817`) — Redis Lua RCE (`whitebox_vex_only`, бэкпорты **Альт 10**, Debian, RHEL + ACL-митигация)
  - `BDU:2025-14561` (`CVE-2025-41115`) — Grafana Enterprise SCIM (`safe_check_and_vex`, `GET /api/health` + бэкпорт **Альт 10**)
  - `BDU:2024-01125` (`CVE-2024-21762`) — Fortinet FortiOS SSL VPN (`safe_check_only`)
  - `BDU:2023-06364` (`CVE-2023-22515`) — Atlassian Confluence Broken Access Control (`safe_check_and_vex`)
  - `BDU:2024-08612` (`CVE-2024-34882`) — 1С-Битрикс: Управление сайтом (`safe_check_only`)
  - `BDU:2024-00750` (`CVE-2024-23897`) — Jenkins CLI `args4j` (`safe_check_and_vex`, с учётом **РЕД ОС 7.3**)
- `examples/results/` — эталонный результат `example.result.json` и сгенерированные из него документы `example.openvex.json` и `example.cdx.json`.
- `tools/valkire_lint.py` — эталонный CLI-линтер с исполнением парных фикстур (Python 3.10+, только stdlib).
- `tools/valkire2vex.py` — эталонный валидатор и конвертер `valkire.result.v1` → OpenVEX v0.2.0 / CycloneDX 1.5 VEX (Python 3.10+, только stdlib).
- `tools/test_valkire_lint.py` и `tools/test_valkire2vex.py` — 37 unit-, негативных, мутационных и CLI-тестов.
- `docs/INTEROPERABILITY.md` — спецификация совместимости с OpenVEX v0.2.0 и CycloneDX 1.5 VEX (Раздел 10).
- `VALKIRE_Standard_v1_0.pdf` — официальное PDF-издание спецификации `VALKIRE-STD-001` (редакция `1.1.0`, 7 страниц).
- `.github/workflows/validate-rules.yml` — автоматическая CI-проверка всех Pull Request.

## Открытый стандарт и коммерческая платформа `SOCSystem · VALKIRE`

Этот репозиторий содержит **открытую спецификацию стандарта**, эталонные утилиты и 10 примеров правил.

Для промышленного внедрения в контуре заказчика доступна коммерческая платформа **[SOCSystem · VALKIRE](https://socsystem.ru)**:
- **Движок защитной валидации** с изоляцией Egress Proxy (IP-Pinning), криптографическим хранилищем доказательств (AES-256-GCM + SHA3-256 / ГОСТ), Read-Only SSH-коллектором, контролем повторной проверки (2-МР) и адаптивным ядром `SOCSystem Core` (технологии DNA, Bandit и MCTS).
- **Подписка `VALKIRE Verified RulePack`** — оперативные криптографически подписанные пакеты правил под критические БДУ ФСТЭК и обновления отечественных ОС.
- **Отчётность под ФСТЭК России** — выгрузка OpenVEX, CycloneDX VEX, Протокола анализа защищённости и материалов для защиты показателя КЗИ.

## Лицензии и товарные знаки

- Код утилит (`tools/`) и примеры правил (`examples/`): **[Apache License 2.0](LICENSE)**.
- Текст спецификации и JSON Schema (`spec/`, `docs/`): **[CC BY 4.0](LICENSE-SPEC.md)**.
- Наименования **SOCSystem**, **VALKIRE** и **VALKIRE Verified RulePack** защищены политикой товарных знаков — см. [TRADEMARKS.md](TRADEMARKS.md).

## Официальный сайт, лицензирование и коммерческие модули

- **Официальная страница стандарта:** [https://socsystem.ru/standard.html](https://socsystem.ru/standard.html)
- **Спецификация (`SPEC` / документация):** [CC BY 4.0](LICENSE-SPEC.md) — свободная реализация с обязательным указанием авторства `SOCSystem / VALKIRE`.
- **Утилиты (`valkire_lint.py`, `valkire2vex.py`) и примеры правил:** [Apache License 2.0](LICENSE) (см. также [NOTICE](NOTICE) и [TRADEMARKS.md](TRADEMARKS.md)).
- **Коммерческая платформа SOCSystem (VALKIRE Engine, Time Machine, база правил БДУ ФСТЭК):** распространяется по отдельной коммерческой EULA — подробности в [COMMERCIAL_EULA_SUMMARY.md](COMMERCIAL_EULA_SUMMARY.md).
- **Цитирование в статьях и отчётах:** см. [CITATION.cff](CITATION.cff).
