# Руководство для контрибьюторов (VALKIRE Standard v1.2)

## Быстрый старт: как написать первое правило

1. Скопируйте один из эталонных шаблонов из `examples/templates/`:
   - `minimal_whitebox.valkire.json` — для правил `whitebox_vex_only` (пакеты и бэкпорты ОС РФ);
   - `hybrid_safe_check.valkire.json` — для правил `safe_check_and_vex`.
2. Заполните `rule_id` по рекомендуемой схеме `VLK-BDU-YYYY-NNNNN` и укажите прямую ссылку на карточку `https://bdu.fstec.ru/vul/...` в `meta.sources`.
3. Добавьте парные фикстуры (`vulnerable_*` и `patched_*`) и проверьте правило локально:

```bash
python3 tools/valkire_lint.py path/to/your-rule.valkire.json
```

Ожидаемый результат: `[PASS]`.

## Чеклист перед отправкой Pull Request

- [ ] `schema_version` равен `"valkire.rule.v1"`.
- [ ] `rule_id` соответствует `^VLK-[A-Z0-9-]{4,48}$` (рекомендуется `VLK-BDU-YYYY-NNNNN`).
- [ ] `identifiers.bdu_id` указан в формате `BDU:YYYY-NNNNN`.
- [ ] В `meta.sources` присутствует прямая ссылка на БДУ ФСТЭК (если доступна) и на vendor advisory / CVE.
- [ ] Секция `safety` заполнена строго по контракту (`non_destructive: true`, `forbid_body_payload: true`, `waf_bypass_forbidden: true`, методы только из `GET`/`HEAD`/`OPTIONS`).
- [ ] Присутствует минимум одна пара фикстур (`vulnerable_*` + `patched_*`), и линтер исполняет их без ошибок.

## Правила заполнения `backport_versions`

- Используйте ключи дистрибутивов в нижнем регистре: `astra`, `redos`, `altlinux`, `debian`, `rhel`.
- Указывайте точную строку версии из пакетного менеджера (`dpkg -l` / `rpm -qa`), например `1:9.6p1-2~deb10u1astra8se5` или `8.7p1-38.el9_4.1.redos`.
- Убедитесь, что `patched_whitebox` проверяет реальный бэкпорт или исправленную ветку, а `vulnerable_whitebox` — заведомо уязвимую версию.
