# Статус реализации Outgate

Обновлено: 2026-12-21. Общий статус gateway, SDK и service-template хранится в этом файле в `docs/implementation-status.md` репозитория gateway. Он описывает фактическую реализацию и доказательства, а нормативные требования остаются в [ТЗ](requirements.md) и [матрице приёмки](acceptance-matrix.md).

## Точка продолжения

- **Задача:** подключить общий public/signed handler к ограниченному CLI deployment с реальными grant, policy, key, session и SQLite replay.
- **Результат:** явный `mixed-http-milestone-v1` выдаёт отдельному mTLS caller grant ID и caller key, сохраняет durable background permission `caller → demo` для `GET /hello` и создаёт независимый recipient replay namespace. Template связывает общий SDK handler с живой регистрацией, закреплёнными SPKI/serial gateway, ограниченной локальной политикой и действующей mTLS-синхронизацией отзывов. Public и signed используют lease до 5s. Существующий public-only installation schema продолжает обслуживаться. См. [стенд](public-http-milestone.md).
- **Незавершённое:** общий production launcher, JWT/user authority, обновляемые recipient policy/key/session authorities, сквозные сценарии отзывов, rotation и restart. Текущий mixed profile работает на loopback с политикой установки и ограниченным сроком действия. Public strip, trailers, Upgrade/SSE/WS, Admin/WSS/PostgreSQL остаются.
- **Проверки:** Linux CLI E2E прошли для public-only и mixed со штатными 120s recovery barriers. Mixed E2E подтвердил публичный и подписанный ответ одного handler, одну durable recipient nonce запись и отказы при повторе nonce, неполной подписи, запрещённом методе и отсутствии recipient replay. Для template прошли race/vet, module verify и Linux/Windows SBOM. Cross-compile обоих модулей и затронутых тестовых пакетов прошёл. Первый полный gateway runner остановился на `TestRenewableSignedSSEOutlivesAdmission/HTTP1` с `unexpected EOF`. Три целевых повтора и повторный full runner прошли, причина первого сбоя не установлена.
- **Блокеры:** для production остаются динамическая политика и ключи, полный launcher и платформенная приёмка. Wire-контракт, зависимости и опубликованные SDK pins сохраняются. Native Windows runtime не проверялся.
- **Следующий шаг:** связать JWT/user authority с protected routes, затем проверить отзыв, ротацию и restart в сквозном профиле.

## Срез исходников

| Компонент | Проверенная ревизия | Последний коммит | Закреплённый SDK |
| --- | --- | --- | --- |
| Gateway | `1bf95797c56ec8e9292d279d11b7594cdaef36bc` | 2026-12-18, HTTPS discovery и публичная доставка | `v0.0.0-20261213094659-06f7c54fa6c6` |
| SDK | `896f1e4d5d8b5b9afbe6c13e209fef9d181a1f6f` | 2026-12-17, актуальный допуск исходящего HTTPS | — |
| Service template | `c424a82b9ad241b35caf587f396111dd7897776e` | 2026-12-17, снимки допуска исходящего HTTPS | `v0.0.0-20261217191611-896f1e4d5d8b` |

Ревизии относятся к исходному коду до добавления этого документа. SDK и template — отдельные repositories: [SDK](https://github.com/solodyagin/outgate-sdk), [template](https://github.com/solodyagin/outgate-service-template). Их текущий checkout не заменяет закреплённую зависимость gateway. Проверки каждого модуля выполнялись без local replace, с `GOWORK=off`.

В локальной истории 87 коммитов gateway, 70 SDK и 24 template; в этих checkout нет tags. Количество коммитов не используется для вычисления готовности. Наличие опубликованных releases и результаты удалённого CI при этой оценке не проверялись.

## Оценка готовности

**Стадия: инженерная альфа. Планировочная оценка реализации полного обязательного объёма этапов 1–5 — около 50/100, разумный диапазон 40–55%. Готовность к production не подтверждена.**

Это экспертная модель, а не измеренный процент трудозатрат, покрытия тестами или успешно принятых требований. Веса отражают относительную значимость крупных направлений и могут быть пересмотрены при планировании. Одинаковый балл внутри направления не означает, что каждая его функция реализована одинаково.

Шкала:

- **0:** рабочая реализация в области не обнаружена; отдельная нормативная спецификация не повышает балл.
- **1:** есть контракт, модель, каркас или изолированные primitives; цельная рабочая подсистема отсутствует.
- **2:** работает ограниченная часть подсистемы; значимая интеграция остаётся.
- **3:** есть связанная реализация и компонентные/интеграционные тесты; остаются обязательные функции или приёмка.
- **4:** полный обязательный объём направления подтверждён соответствующей приёмкой на целевых профилях.

Формула: `sum(вес × балл / 4)`. Веса в сумме дают 100. Public ingress получает 2 за подключение обеих веток доставки к одному прикладному обработчику в ограниченном CLI-профиле. Текущий результат `201 / 4 = 50,25`, округлённо 50. Балл 4 требует полной приёмки.

| Направление | Вес | Балл | Основание и остаток |
| --- | ---: | ---: | --- |
| Контракты и совместимость | 10 | 3 | Schemas, golden corpus, validators, историческая контрактная приёмка. Нет полного live Admin API и релизной совместимости; см. [матрицу](acceptance-matrix.md), [compatibility](compatibility.md). |
| QUIC и lifecycle | 15 | 3 | Реальный HTTP/3, admission, reconnect, readiness, drain, quotas; [runtime](../internal/transport/quictunnel/runtime.go), [межмодульные тесты](../internal/transport/quictunnel/driver_test.go). Не закрыты WebSocket/Hijacker и полная платформенная приёмка. |
| WSS | 8 | 1 | Wire codecs и state machine в SDK; [контракт](protocol.md). Готового socket adapter и сквозного WSS path нет; см. [SDK README](https://github.com/solodyagin/outgate-sdk/blob/896f1e4d5d8b5b9afbe6c13e209fef9d181a1f6f/README.md). |
| WebSocket | 7 | 1 | Контракт, framing/state и QUIC spike internal CONNECT. Нет законченного Upgrade/Hijacker bridge для прикладных handlers на обоих транспортных путях. |
| Identity, credentials и межсервисные вызовы | 12 | 3 | mTLS, signed delivery, replay, managed issuer, durable revocations, renewal, discovery; [servicecall](../internal/servicecall/README.md), [renewal tests](../internal/servicecall/security_renewal_test.go). Не завершены полный запуск providers, reload и production-приёмка. |
| Реестр, rollout, mounts и failover | 8 | 3 | Registry models, snapshots, durable registration publication, mount rewrite; [registry](../internal/registry/README.md), [mount tests](../internal/servicecall/mount_test.go). Admin mutation publication и полная failover/rollout приёмка остаются. |
| Admin API, аудит и управление | 10 | 1 | OpenAPI и durable mutation/operation/outbox primitives; [Admin contract](admin-openapi.yaml), [control state](../internal/controlstate/README.md). Нет законченного management listener/RBAC/операций и внешнего аудита. |
| Admin Web / BFF | 7 | 0 | Есть [schema конфигурации](admin-web.schema.json). Рабочая веб-консоль, OIDC/BFF и редактор прав в исходниках не обнаружены. |
| Хранилища и recovery | 8 | 2 | SQLite control/replay/revocations, migrations и recovery fences; [control state](../internal/controlstate/README.md). Обязательные PostgreSQL adapters, offline migration между backend и общий suite не завершены. |
| Публичный ingress и browser integration | 5 | 2 | HTTPS→QUIC, SPA и browser policy tests. Общий SDK handler подключён к [loopback-профилю](public-http-milestone.md) с реальными credential и replay sources. Внешний strip, сессионный контроль SSE/WS, public quotas и trusted proxies остаются. |
| Launcher, service-template и стенд | 5 | 2 | [Стенд](public-http-milestone.md) с явным provisioning поддерживает public-only и смешанный профили. Общий YAML launcher, JWT bootstrap и production acceptance остаются. |
| Эксплуатация, платформы и release acceptance | 5 | 1 | Есть CI definitions Linux/Windows и исторические native milestones. Не подтверждены текущая полная двухплатформенная приёмка, нагрузочные цели, metrics/audit wiring, runbooks и release artifacts; [критерии](acceptance-matrix.md). |

Более точное процентное обещание без декомпозиции оставшейся работы и измерения её сложности создавало бы ложную точность. Надёжнее выводы по воротам поставки:

| Этап ТЗ §7 | Статус | Что мешает закрыть |
| --- | --- | --- |
| 1. Контракты и основа | Историческая локальная приёмка зафиксирована 2026-11-21 | Изменённые позднее контракты требуют актуальных проверок; исторический результат не переносится автоматически на HEAD. |
| 2. QUIC | Значительная частичная реализация | Полный WebSocket/Hijacker и общая приёмка транспортных сценариев. |
| 3. WSS | Основа и контракт | Реальный adapter, multiplexing/flow control, HTTP/SSE/WS interoperability. |
| 4. Тестовая версия | Отдельные части реализованы, этап не принят | Оба транспорта, launcher, Admin API/Web/BFF, metrics, стенд, PostgreSQL, опубликованный SDK и полная приёмка. |
| 5. Production-релиз | Не принят | Полный профиль запуска и security/platform/storage/load/operations acceptance. |

Этапы перекрываются: часть работы этапа 4 уже выполнена до завершения 2–3. Поэтому «закрыт 1 из 5» нельзя переводить в 20% реализации. Опциональные расширения этапа 6 в оценку не входят.

## Проверки и доказательства

Локальное окружение: Linux amd64, Go 1.27.5. Результаты ниже относятся к ревизиям из таблицы, а не к будущим изменениям. Это functional/interoperability проверки существующей реализации; production acceptance ими не заменяется.

| Проверка | Результат 2026-12-21 | Граница доказательства |
| --- | --- | --- |
| Gateway: `GOWORK=off go test ./...` | PASS | Все текущие Go packages; без race/vet в этой команде. Используется SDK pin gateway. |
| Template: `GOWORK=off go test ./...` | PASS | Все текущие Go packages с SDK pin template; успешность API tests не открывает CLI production mode. |
| SDK: `python3 -B tests/check.py full`, первый запуск | FAIL на race test `TestQUICCredentialBeforeRegister/panic`: `operation stalled` | До этого прошли fixtures, Python tests, tracked-path scan, module integrity и SBOM; vet после ошибки не выполнялся. Остальные перечисленные Go packages прошли. |
| SDK: `GOWORK=off GOPROXY=off go test -race ./client -run '^TestQUICCredentialBeforeRegister$' -count=3` | PASS | Три целевых повтора. Причина первоначального таймаута не установлена; это не доказывает устранение нестабильности. |
| SDK: повторный полный `python3 -B tests/check.py full` | PASS: все 11 проверок | Fixtures, Python tests, tracked-path scan, module integrity, SBOM, все Go race tests и vet. Первый таймаут остаётся зарегистрированным как невыясненная нестабильность. |
| Gateway: `python3 -B tests/check.py full` | BLOCKED: `ModuleNotFoundError: jsonschema` на первом validator | Полный набор не выполнен. Требуются dependencies из `tests/requirements-contracts.txt`; отсутствие зависимости окружения не записывается как дефект gateway. |
| Документация статуса и миграция ссылок | PASS: локальные Markdown targets, 12 строк оценки, сумма весов 100 и числитель 191, отсутствие старых внешних ссылок в инструкциях | Проверен новый файл и изменённая навигация; статус включён в состав изменений repository gateway. |
| Текущая сессия: component process owner | PASS: deployment race tests/vet, все gateway Go race tests/vet, module integrity, SBOM, Windows build и deployment test compile | Рабочее дерево поверх gateway `7cf14c3`; SDK pins и SDK/template исходники не менялись. Реальные provisioned SQLite + HTTPS/UDP проверяют 503 при recovery и остановку. Это доказательство предыдущего component шага; текущий сквозной milestone проверен отдельно ниже. Windows проверен только cross-compile. |
| Предыдущий component шаг: полный gateway runner | Тогда BLOCKED на отсутствующем `jsonschema`; устранено в текущей сессии | Pinned dependencies установлены в isolated tools-каталог; полный runner ниже прошёл с его PYTHONPATH. |
| Public HTTP milestone: gateway full runner | PASS: все 18 проверок | Рабочее дерево поверх `7cf14c3`, исходный SDK pin сохранён; contracts, Python suite, module integrity, SBOM, все Go race tests/vet и отдельный pinned dependency suite. |
| Public HTTP milestone: template | PASS: `GOWORK=off GOPROXY=off go test -race ./...`, `go vet ./...` | Template commit `c092d89` (поверх `c424a82`); SDK pin `v0.0.0-20261217191611-896f1e4d5d8b`, без replace. |
| Public HTTP milestone: реальный Linux E2E | PASS: `python3 -B tests/milestone_e2e.py` | Самостоятельная сборка двух modules, новая временная установка, реальный 120s barrier, HTTPS с доверенным CA → reverse QUIC/HTTP3 → `Hello from Outgate service!`; неправильный grant и CA, повторное provisioning, default refusal, 404 unknown path, 503 after disconnect, оба процесса завершаются с кодом 0. Не доказательство полной production приёмки. |
| Public HTTP milestone: Windows | PASS: оба `go build ./...` и deployment/registry/controlstate и template app `go test -c` | Только cross-compile linux→windows/amd64, без native runtime acceptance. |
| Общий incoming handler: SDK `be805e1` | PASS: full runner (11), targeted native-expiry race, Windows build + delivery/client test compile | Real reverse HTTP/3, обе ветки одного handler, HMAC/RAM replay, no fallback, lease expiry, exact tuple. Тестовые authority callbacks не подтверждают production providers. |
| Общий incoming handler: новый template SDK pin | PASS: Linux/Windows compiled SBOM, module integrity, govulncheck (`No vulnerabilities found`) | SDK `v0.0.0-20261221104404-be805e170f9e` скачан из опубликованного revision без replace; MIT notice совпадает. Дополнительно PASS: template race/vet/Windows build + app test compile и повторный two-process public-only CLI E2E с реальным 120s barrier. |
| CLI mixed delivery и public-only regression | PASS: Linux E2E со штатными 120s recovery barriers | Рабочие деревья gateway поверх `42d8a4f` и template поверх `6165696`. Пины SDK соответственно `v0.0.0-20261213094659-06f7c54fa6c6` и `v0.0.0-20261221104404-be805e170f9e`. Отдельный mTLS caller через gateway и reverse HTTP/3 получает ответ общего handler, тест подтверждает commit nonce в recipient DB. |
| CLI mixed delivery: gateway full runner | PASS: 18 проверок в повторном прогоне | Первый прогон остановился на `unexpected EOF` в HTTP/1 SSE race test. Три целевых race-повтора прошли. |
| Native Windows, актуальный удалённый CI, PostgreSQL и load acceptance | Не выполнялись в этой оценке | Workflow definitions и исторические ссылки не подтверждают текущий полный профиль. |

Исходники тестов подтверждают наличие отдельных реальных интеграций: [public HTTPS→native tunnel](../internal/publichttp/tunnel_test.go), [SDK drain/readiness interoperability](../internal/transport/quictunnel/driver_test.go), [mTLS publication→synchronization](../internal/servicecall/publisher_client_test.go), [discovery с current grant/policy](../internal/servicecall/discovery_test.go). Существование этих тестов и успешный package run не означают прохождение всех 107 сценариев матрицы в полном профиле.

## Критический путь и критерии следующего milestone

1. **Воспроизводимый запуск QUIC + SQLite + обычный HTTP.** Loopback-стенд проверен для public HTTPS и signed background delivery до одного SDK handler. Следующий объём включает JWT/user authority, обновление ключей и политики и полный launcher. Воспроизвести отзыв, ротацию и перезапуск с durable state и зафиксировать проверенные SDK pins и границы профиля.
2. **Завершить QUIC-функциональность и WSS.** Доказать WebSocket совместимость обычных handlers, bounded streaming/cancel/flow control и изоляцию каналов. Пройти одинаковые сценарии QUIC-only, WSS-only и mixed, где это требуется.
3. **Собрать control plane.** Runtime Admin API с RBAC/revision/idempotency/publication/audit, затем BFF/Web с редактором прав. Проверить реальные endpoints против OpenAPI, включая отказ и сбои транзакций.
4. **Закрыть второй backend и эксплуатацию.** PostgreSQL, migration/backup/restore, наблюдаемость, resource limits и общий стенд. Выполнить native Linux/Windows suites и нагрузочные цели.
5. **Принять релиз.** Привязать каждый обязательный сценарий матрицы к результату на конкретном revision/OS/transport/backend; выпустить согласованные SDK/template/gateway artifacts. До этого production-ready статус не присваивать.

## Как поддерживать статус

- Обновлять «Точку продолжения» после завершённого шага: результат, незавершённое, проверки, блокеры и следующий шаг.
- При изменении реализации обновлять соответствующие баллы и доказательства, дату, revisions и SDK pins. Веса менять с объяснением; не поднимать процент только за новые коммиты или количество тестов.
- Различать контракт, рабочий компонент, связанную интеграцию и полную приёмку. Для принятого сценария указывать revision, профиль и результат; непроверенное отмечать явно.
- Не хранить второй общий статус в SDK/template или вне Git. Оттуда ссылаться на этот файл; при отсутствии gateway checkout использовать repository URL.
- История изменений хранится в Git. Не дописывать бесконечный changelog в «Точку продолжения», не включать credentials, персональные или временные пути.
