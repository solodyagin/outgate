# Правила разработки Outgate

## Источники и порядок работы

- Начните с [карты контекста](docs/context-map.md): читайте только относящиеся к задаче разделы ТЗ, protocol/schema и код с тестами. Нормативные требования обязательны; production имеет приоритет над development. Карта — навигация, не замена контракта.
- Реализуйте проверяемые части этапов из раздела 7 ТЗ. В [implementation-status.md](docs/implementation-status.md) указывайте фактически выполненное и оставшиеся проверки; каркас или unit tests не означают завершённую приёмку.
- Перед продолжением прочитайте «Точку продолжения» в [implementation-status.md](docs/implementation-status.md), сверьте с кодом и Git. После завершённого шага и перед остановкой обновите задачу, результат, незавершённое, проверки текущей сессии, блокеры и следующий шаг. Историю читайте по ссылкам только при необходимости; не дублируйте её и не создавайте отдельный changelog точки продолжения.
- Общий статус gateway/SDK/template хранится только в отслеживаемом [implementation-status.md](docs/implementation-status.md) в `docs/` gateway и входит в его коммиты. Не создавайте внешнюю или компонентную копию. Если файл отсутствует, восстановите его по Git и сверьте с кодом; неизвестное отмечайте явно.
- Изменение wire-контракта требует синхронного обновления ТЗ, protocol/schema, golden fixtures и тестов. Не меняйте нормативные fixtures только ради прохождения реализации.
- Не публикуйте реальные домашние каталоги, персональные пути и расположение локальных резервных копий, включая документы, отчёты проверок и сообщения коммитов. Используйте относительные пути, ссылки на repositories и явные нейтральные placeholders (`<user>`, `${USER}`, `<temporary-directory>`). Конкретные временные пути заменяйте описанием назначения файла; системные пути и переносимые примеры команд допустимы.

## Границы архитектуры

- Код самостоятельный. Запрещены reverst imports, транзитивные зависимости, vendoring, копирование/адаптация исходников и запуск reverst как обязательного инструмента.
- Gateway, [SDK](https://github.com/solodyagin/outgate-sdk) и [service-template](https://github.com/solodyagin/outgate-service-template) — отдельные repositories/modules (ТЗ 10.3), локально возможны соседние checkout. Не вкладывайте SDK/template в gateway, не создавайте фиктивные remotes/releases. Текущее состояние смотрите в общем статусе.
- SDK не импортирует gateway; `protocol/v1` содержит только wire types/codecs/чистые helpers. SQL, sockets, RBAC и административный код сюда не входят. Не дублируйте wire definitions в gateway.
- Не начинайте QUIC adapter до сквозного spike напрямую на quic-go с reverse HTTP/3, stream 0 exclusion, streaming/cancel, internal CONNECT и проверкой Linux/Windows. Не подменяйте HTTP/3 самодельным framing поверх QUIC.

## Инварианты

- Production по умолчанию, fail closed. Никаких автоматических transport/security fallback, InsecureSkipVerify, фиктивных identity и логирования credentials.
- Ограничивайте размеры до выделения памяти. Не буферизуйте целиком HTTP body. После начала передачи запроса business retry запрещён для любого метода.
- Нормализация префиксов и однократное декодирование URI различаются. Не применяйте path.Clean и повторный decode. Известный недоступный маршрут не уходит в SPA fallback.
- При добавлении зависимости фиксируйте версию, проверяйте совместимость и безопасность, лицензии и SBOM. Не выбирайте версии по историческому go.mod архитектурного референса.
- Не создавайте обязательный go.work/локальные replace в публикуемых модулях. Standard-library-only части должны проверяться без registry.

## Проверка

- [Обязательные проверки и прямые команды](docs/checks.md): `python3 -B tests/check.py package ./internal/registry` — целевые; `contracts` — контракты; `full` — полный локальный набор. Целевые проверки не заменяют итоговые; Windows compile, parser/fuzz и межрепозиторные проверки выполняются отдельно по области изменения. SDK revision и compiled inventory должны соответствовать закреплённому graph без local replace.
- В ответе указывайте область/результат и ограничения, полные логи оставляйте для диагностики. Не повторяйте успешные проверки без новых изменений или неразрешённой неопределённости.

## Локальные скилы

- [commit](.agents/skills/commit/SKILL.md) — подготовка сообщений и создание Git-коммитов по Conventional Commits с проверками Outgate.

При использовании прочитайте `SKILL.md` и указанные в нём правила именования.

## Навыки Go

Приоритет имеют ТЗ и протокол Outgate, затем архитектурные ограничения репозитория,
локальные правила разработки и только затем [рекомендации Go](.agents/third-party/samber-cc-skills-golang/README.md).
Читайте только нужные для задачи `.agents/skills/golang-<имя>/SKILL.md` и относящиеся к ней материалы.
Ссылки на отсутствующие навыки — необязательные внешние рекомендации.

| Задача | Имена после `golang-` |
|---|---|
| QUIC, WSS, WebSocket | concurrency, context, safety, security |
| Авторизация, mTLS | security, error-handling, safety |
| Graceful drain | concurrency, context, testing |
| HTTP streaming | performance, benchmark, safety |
| SQLite | database, context, error-handling |
| Публикация SDK | dependency-management, continuous-integration |
| Диагностика | troubleshooting, observability |
| Рефакторинг | refactoring, code-style, testing |

Сохраняйте production-first и fail-closed. Не ослабляйте TLS, mTLS, авторизацию и транспортные ограничения.
После начала передачи бизнес-запроса запрещён повтор для любого метода.
Не меняйте архитектуру и не добавляйте зависимости автоматически по рекомендациям навыков.
Команды из примеров и шаблоны CI не запускайте автоматически.
