# Статус реализации Outgate

Обновлено: 2026-12-21. Общий статус gateway, SDK и service-template хранится в этом файле в `docs/implementation-status.md` репозитория gateway. Он описывает фактическую реализацию и доказательства, а нормативные требования остаются в [ТЗ](requirements.md) и [матрице приёмки](acceptance-matrix.md).

## Точка продолжения

- **Задача:** объединить публичную и подписанную входящую доставку в одном handler и подключить опцию к runtime API шаблона; проверить, закоммитить и опубликовать изменения.
- **Результат:** SDK `be805e1` добавляет явный `HandlerConfig.Public` с независимым current-authority callback и отдельным `PublicFromContext`. Signed HMAC/delegation/grant/policy/replay путь сохранён; любой признак security envelope остаётся на signed пути, без fallback при ошибке. Public tuple дополнительно сверяется SDK Client с exact registration; callback и config копируются на construction. Native lease≤5s ограничивает HTTP/3 I/O и actual cleanup. Template `6165696` закрепляет published SDK `v0.0.0-20261221104404-be805e170f9e`; NewTunnel/DeploymentAuthorities/SQLite bootstrap передают Incoming.Public, unsupported strip отклоняется до соединения. Обновлены SBOM/checksum и проверен MIT notice скачанного модуля.
- **Незавершённое:** полноценная композиция public/signed authorities для CLI deployment (текущая CLI serve-milestone остаётся public-only), JWT/user authority для защищённых маршрутов, rotation/recovery/production config consumers. Новый public binding требует independent verified gateway/session/grant/policy/credential source; TLS handshake или наличие настроек его не заменяют. Public strip, trailers, Upgrade/SSE/WS не включены. Общий production launcher/Admin/WSS/PostgreSQL и полная приёмка остаются.
- **Проверки:** SDK full runner PASS (11 проверок), targeted public native-expiry race test PASS; real reverse HTTP/3 mixed-handler tests проверяют public/signed dispatch, HMAC, повторный nonce, partial envelopes без fallback, policy deny, foreign tuple, detached configuration и native expiry. Providers/replay в новых mixed tests тестовые/RAM; это functional interoperability границы, не production provider acceptance. Template race/vet/module verification, Linux/Windows SBOM, Windows build/app test compile и govulncheck — PASS для опубликованного pin. Повторный two-process public-only CLI E2E со штатным 120s barrier — PASS; это regression прежнего CLI, а не приёмка mixed CLI providers.
- **Блокеры:** wire-контракт не менялся, SDK/gateway imports и local replace не добавлялись; прежний public CLI не объявляется mixed deployment. Native Windows runtime и production providers отдельно не приняты.
- **Следующий шаг:** связать реальные incoming public/signed grant/policy/key/session providers в deployment CLI и проверить внешнюю и межсервисную доставку до одного прикладного handler с durable recipient replay; затем JWT/user authority и сценарии отзывов/rotation/restart.

## Срез исходников

| Компонент | Проверенная ревизия | Последний коммит | Закреплённый SDK |
| --- | --- | --- | --- |
| Gateway | `1bf95797c56ec8e9292d279d11b7594cdaef36bc` | 2026-12-18, HTTPS discovery и публичная доставка | `v0.0.0-20261213094659-06f7c54fa6c6` |
| SDK | `896f1e4d5d8b5b9afbe6c13e209fef9d181a1f6f` | 2026-12-17, актуальный допуск исходящего HTTPS | — |
| Service template | `c424a82b9ad241b35caf587f396111dd7897776e` | 2026-12-17, снимки допуска исходящего HTTPS | `v0.0.0-20261217191611-896f1e4d5d8b` |

Ревизии относятся к исходному коду до добавления этого документа. SDK и template — отдельные repositories: [SDK](https://github.com/solodyagin/outgate-sdk), [template](https://github.com/solodyagin/outgate-service-template). Их текущий checkout не заменяет закреплённую зависимость gateway. Проверки каждого модуля выполнялись без local replace, с `GOWORK=off`.

В локальной истории 87 коммитов gateway, 70 SDK и 24 template; в этих checkout нет tags. Количество коммитов не используется для вычисления готовности. Наличие опубликованных releases и результаты удалённого CI при этой оценке не проверялись.

## Оценка готовности

**Стадия: инженерная альфа. Планировочная оценка реализации полного обязательного объёма этапов 1–5 — около 49/100, разумный диапазон 40–55%. Готовность к production не подтверждена.**

Это экспертная модель, а не измеренный процент трудозатрат, покрытия тестами или успешно принятых требований. Веса отражают относительную значимость крупных направлений и могут быть пересмотрены при планировании. Одинаковый балл внутри направления не означает, что каждая его функция реализована одинаково.

Шкала:

- **0:** рабочая реализация в области не обнаружена; отдельная нормативная спецификация не повышает балл.
- **1:** есть контракт, модель, каркас или изолированные primitives; цельная рабочая подсистема отсутствует.
- **2:** работает ограниченная часть подсистемы; значимая интеграция остаётся.
- **3:** есть связанная реализация и компонентные/интеграционные тесты; остаются обязательные функции или приёмка.
- **4:** полный обязательный объём направления подтверждён соответствующей приёмкой на целевых профилях.

Формула: `sum(вес × балл / 4)`. Веса в сумме дают 100. Баллы launcher повышены с 1 до 2 за работающий ограниченный сквозной профиль; остальные оценки сохранены. Текущий результат: `196 / 4 = 49`, округлённо 49. Ни одна подсистема не получила 4 без доказанной полной приёмки.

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
| Публичный ingress и browser integration | 5 | 1 | Есть HTTPS→QUIC, SPA и browser policy tests; [реальный tunnel test](../internal/publichttp/tunnel_test.go). Полный путь ограничен: внешний strip, общий signed/public handler binding, сессионный контроль SSE/WS, public quotas и trusted proxies остаются; [границы](../internal/deployment/README.md). |
| Launcher, service-template и стенд | 5 | 2 | Добавлен [ограниченный public-only стенд](public-http-milestone.md): два executable, явный provisioning, реальные authority и HTTPS→QUIC→handler с полным recovery barrier. Общий YAML launcher, signed/JWT template bootstrap, полноценный deployment и production acceptance остаются. |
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
| Native Windows, актуальный удалённый CI, PostgreSQL и load acceptance | Не выполнялись в этой оценке | Workflow definitions и исторические ссылки не подтверждают текущий полный профиль. |

Исходники тестов подтверждают наличие отдельных реальных интеграций: [public HTTPS→native tunnel](../internal/publichttp/tunnel_test.go), [SDK drain/readiness interoperability](../internal/transport/quictunnel/driver_test.go), [mTLS publication→synchronization](../internal/servicecall/publisher_client_test.go), [discovery с current grant/policy](../internal/servicecall/discovery_test.go). Существование этих тестов и успешный package run не означают прохождение всех 107 сценариев матрицы в полном профиле.

## Критический путь и критерии следующего milestone

1. **Воспроизводимый запуск QUIC + SQLite + обычный HTTP.** Ограниченный loopback public-only профиль реализован и проверен; следующий объём — полный launcher и signed/JWT bootstrap с обязательными authority/providers, provisioning и shutdown. Подготовить инструкцию с тестовыми CA/credentials без секретов в Git. Из чистых checkout получить публичный HTTPS-ответ handler, корректный отказ при отсутствии обязательной конфигурации и завершение обоих процессов. Зафиксировать точные SDK pins и область поддержанного профиля; сохранить отказ полного production launch до подключения всех обязательных настроек.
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
