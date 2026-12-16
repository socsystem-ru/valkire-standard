# VALKIRE Standard v1 (`valkire.rule.v1`)

[![Standard](https://img.shields.io/badge/standard-valkire.rule.v1-38bdf8)](#)
[![Code License](https://img.shields.io/badge/code%20license-Apache%202.0-22c55e)](LICENSE)
[![Spec License](https://img.shields.io/badge/spec%20license-CC%20BY%204.0-8b5cf6)](LICENSE-SPEC.md)
[![BDU FSTEC](https://img.shields.io/badge/focus-BDU%20FSTEC%20%2B%20OpenVEX-0d9488)](#)
[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25276660.svg)](https://doi.org/10.5281/zenodo.25276660)

**VALKIRE Standard v1** (Validated Attack-surface & Live Knowledge-driven Intelligence for Risk Evidence) — открытый формат описаний **неразрушающих защитных проверок уязвимостей** для российской практики ИБ (БДУ ФСТЭК России, OpenVEX, бэкпорты Astra Linux / РЕД ОС / Debian). 

Не является нормативным документом или официальным стандартом ФСТЭК России; предназначена для машиночитаемой работы с открытыми карточками БДУ ФСТЭК, CVE/KEV и OpenVEX.

> **Принцип стандарта:** правило `.valkire.json` читается инженером глазами за 30 секунд и архитектурно не может нанести ущерб промышленной инфраструктуре. В формате разрешены только безопасные методы (`GET`, `HEAD`, `OPTIONS`) и анализ версий/бэкпортов через White-box OpenVEX.

## Зачем открытый стандарт, если уже есть Nuclei и коммерческие сканеры

| Критерий | Атакующие шаблоны (Nuclei и аналоги) | VALKIRE Standard v1 (`valkire.rule.v1`) |
|---|---|---|
| Назначение | Пентест, bug bounty, активная эксплуатация | **Защитная валидация** на промышленном контуре (без риска простоя) |
| Опора на БДУ ФСТЭК | Отсутствует или вторична | **Первичная основа** (`BDU:YYYY-NNNNN` + тристейт `has_exploit`) |
| Отечественные ОС (Astra / РЕД ОС) | Частые ложные тревоги из-за бэкпортов | Встроенная таблица `backport_versions` и учёт компенсирующих мер (OpenVEX) |
| Защита от поломки прода | Нет жёстких ограничений на POST/payload | **Жёсткий запрет** на `POST/PUT/DELETE` и разрушающие нагрузки в схеме |
| Встроенные автотесты | Нет в самом правиле | Обязательные фикстуры `vulnerable` и `patched` внутри файла |

## Структура репозитория

- `spec/valkire-rule-v1.schema.json` — официальная JSON Schema формата `valkire.rule.v1`.
- `examples/rules/` — 5 открытых примеров правил по реальным громким карточкам БДУ ФСТЭК с публичными эксплоитами (`has_exploit=true`):
  - `BDU:2024-04914` (`CVE-2024-6387`) — OpenSSH `regreSSHion` (с бэкпортом **Astra Linux SE 1.8**)
  - `BDU:2024-01125` (`CVE-2024-21762`) — Fortinet FortiOS SSL VPN RCE
  - `BDU:2023-06364` (`CVE-2023-22515`) — Atlassian Confluence Broken Access Control (CVSS 10.0)
  - `BDU:2024-08612` (`CVE-2024-34882`) — 1С-Битрикс: Управление сайтом
  - `BDU:2024-00750` (`CVE-2024-23897`) — Jenkins CLI `args4j` (с учётом **РЕД ОС 7.3**)
- `tools/valkire_lint.py` — лёгкий открытый CLI-линтер (без внешних зависимостей, только Python 3.10+).
- `.github/workflows/validate-rules.yml` — CI-проверка всех Pull Request.

## Быстрый старт (за 30 секунд)

```bash
python3 tools/valkire_lint.py examples/rules/
```

## Открытый стандарт и коммерческая платформа `SOCSystem · VALKIRE`

Этот репозиторий содержит **открытую спецификацию стандарта**, открытый линтер и примеры правил.

Для промышленного внедрения в контуре заказчика доступна коммерческая платформа **[SOCSystem · VALKIRE](https://socsystem.ru)** :
- **Движок защитной валидации** с изоляцией Egress Proxy (IP-Pinning), криптографическим хранилищем доказательств (AES-256-GCM + SHA3-256 / ГОСТ), Read-Only SSH-коллектором, контролем повторной проверки (2-МР) и адаптивным ядром `SOCSystem Core` (технологии DNA, Bandit и MCTS).
- **Подписка `VALKIRE Verified RulePack`** — оперативные криптографически подписанные пакеты правил под новые критические БДУ ФСТЭК (в том числе в рамках SLA 24 часа) и обновления отечественных ОС.
- **Отчётность под ФСТЭК России** — выгрузка OpenVEX, Протокола анализа защищённости и материалов для защиты показателя КЗИ.

## Лицензии и товарные знаки

- Код линтера (`tools/`) и примеры правил (`examples/`): **[Apache License 2.0](LICENSE)**.
- Текст спецификации и JSON Schema (`spec/`): **[CC BY 4.0](LICENSE-SPEC.md)**.
- Наименования **SOCSystem**, **VALKIRE** и **VALKIRE Verified RulePack** защищены политикой товарных знаков — см. [TRADEMARKS.md](TRADEMARKS.md).

## Официальный сайт, лицензирование и коммерческие модули

- **Официальная страница стандарта и песочница:** [https://socsystem.ru/standard.html](https://socsystem.ru/standard.html)
- **Спецификация (`SPEC` / документация):** [CC BY 4.0](LICENSE-SPEC.md) — свободная реализация с обязательным указанием авторства `SOCSystem / VALKIRE`.
- **JSON Schema, примеры правил и CLI-линтер:** [Apache License 2.0](LICENSE) (см. также [NOTICE](NOTICE) и [TRADEMARKS.md](TRADEMARKS.md)).
- **Коммерческая платформа SOCSystem (VALKIRE Engine, Time Machine, база правил БДУ ФСТЭК):** распространяется по отдельной коммерческой EULA — подробности в [COMMERCIAL_EULA_SUMMARY.md](COMMERCIAL_EULA_SUMMARY.md).
- **Цитирование в статьях и отчётах:** см. [CITATION.cff](CITATION.cff).
