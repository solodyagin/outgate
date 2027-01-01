# Статус реализации Outgate

Обновлено: 2027-01-01. Общий статус gateway, SDK и service-template хранится в этом файле в `docs/implementation-status.md` репозитория gateway. Он описывает фактическую реализацию и доказательства, а нормативные требования остаются в [ТЗ](requirements.md) и [матрице приёмки](acceptance-matrix.md).

## Точка продолжения

- **Задача.** Опубликовать SDK, закрепить его в gateway и template и подтвердить длинный chunked POST через QUIC и rollout смешанного пула на двух VM при заданном RTT 40 мс.
- **Результат.** SDK опубликован. Шаблон включает продление допуска для `/upload` в профиле смешанного стенда и удерживает привязку к исходной туннельной сессии, маршруту и сроку grant. На двух VM chunked POST на 2 МиБ выдержал паузу 6 с после чтения 256 КиБ и завершился на исходной QUIC-реплике во время drain. Новые запросы приняла WSS-реплика. SDK также распознаёт известные временные QUIC close codes, даже если кадр отказа в регистрации потерян. Backoff применяется только к подключению и регистрации.
- **Незавершённое.** Полный проход обеих фаз recovery и rejoined при RTT 40 мс, приёмка на разных физических хостах, совместимость WebSocket-библиотек и production-параметры публичного WebSocket.
- **Проверки.** Повторный прогон с текущим SDK подтвердил один вход контрольного chunked POST после шестисекундной паузы. Из 548 нагрузочных POST 540 доставлены ровно один раз, восемь получили HTTP 503 до входа в обработчик. Ноль повторов и расхождений с квитанциями. ICMP-медиана 42,40/45,60 мс, p95/p99 drain 1324,97/1349,58 мс. Прошли полные проверки gateway и SDK, race и vet шаблона, Windows/amd64 сборка и сверка SBOM. [Методика и замеры](checks.md#нагрузочный-стенд-с-контролируемым-rtt)
- **Блокеры.** Во время recovery WSS-реплика завершилась при проверке credential-состояния до готовности замены QUIC. Финальная калибровка выявила отдельные всплески RTT до 272 мс. Нативная Windows и браузерная приёмка требуют соответствующих сред.
- **Следующий шаг.** Разделить в диагностике сбой синхронизации, истечение свежести credential-снимка и ошибку его применения в WSS, затем повторить приёмку recovery и rejoined при контролируемом RTT.

## Срез исходников

| Компонент | Проверенная ревизия | Область текущих изменений | Закреплённый SDK |
| --- | --- | --- | --- |
| Gateway | Коммит с этой редакцией статуса | Chunked POST при QUIC drain и аудит VM-прогона при RTT 40 мс | `v0.0.0-20270101092414-54f9a59671b3` |
| SDK | `54f9a59` | Продление допуска обычного публичного HTTP и распознавание временных QUIC close codes | — |
| Service template | `c436038` | Продление допуска `/upload`, диагностика туннеля и нормативный период синхронизации на удалённом стенде | `v0.0.0-20270101092414-54f9a59671b3` |

SDK и template хранятся в отдельных репозиториях. Опубликованная зависимость закреплена в `go.mod` шлюза и шаблона. [SDK](https://github.com/solodyagin/outgate-sdk) · [Service template](https://github.com/solodyagin/outgate-service-template).

## Оценка готовности

**Стадия: инженерная альфа. Планировочная оценка реализации полного обязательного объёма этапов 1–5 — около 55/100, разумный диапазон 45–60%. Готовность к production не подтверждена.**

Это экспертная модель, а не измеренный процент трудозатрат, покрытия тестами или успешно принятых требований. Веса отражают относительную значимость крупных направлений и могут быть пересмотрены при планировании. Одинаковый балл внутри направления не означает, что каждая его функция реализована одинаково.

Шкала:

- **0:** рабочая реализация в области не обнаружена; отдельная нормативная спецификация не повышает балл.
- **1:** есть контракт, модель, каркас или изолированные primitives; цельная рабочая подсистема отсутствует.
- **2:** работает ограниченная часть подсистемы; значимая интеграция остаётся.
- **3:** есть связанная реализация и компонентные/интеграционные тесты; остаются обязательные функции или приёмка.
- **4:** полный обязательный объём направления подтверждён соответствующей приёмкой на целевых профилях.

Формула `sum(вес × балл / 4)`. Веса в сумме дают 100. WSS получает 2 за рабочий loopback-профиль, WebSocket получает 3 за сквозные сценарии на обоих транспортах. Текущий результат `223 / 4 = 55,75`. Балл 4 требует полной приёмки.

| Направление | Вес | Балл | Основание и остаток |
| --- | ---: | ---: | --- |
| Контракты и совместимость | 10 | 3 | Schemas, golden corpus, validators, историческая контрактная приёмка. Нет полного live Admin API и релизной совместимости; см. [матрицу](acceptance-matrix.md), [compatibility](compatibility.md). |
| QUIC и lifecycle | 15 | 3 | HTTP/3, admission, reconnect, readiness, drain, quotas и WebSocket CONNECT. Проверен drain публичного WebSocket при остановке шлюза и сервиса. Остаётся полная платформенная приёмка. [Runtime](../internal/transport/quictunnel/runtime.go) · [Межмодульные тесты](../internal/transport/quictunnel/driver_test.go) |
| WSS | 8 | 2 | TLS 1.3 mTLS, Upgrade, multiplexing, HTTP и WebSocket в [SDK](https://github.com/solodyagin/outgate-sdk/tree/aa31828/transport/wss) и [защищённом профиле](public-http-milestone.md). Шаблон восстанавливает подключение после обрыва. Остаются полный набор WSS-сценариев и приёмка под нагрузкой. |
| WebSocket | 7 | 3 | Публичный HTTPS Upgrade через QUIC CONNECT и WSS предоставляет Gorilla WebSocket виртуальный HTTP/1.1 и `Hijacker` с сессионной квотой. Остаются матрица совместимости прикладных библиотек и полная приёмка. |
| Identity, credentials и межсервисные вызовы | 12 | 3 | mTLS, signed delivery, replay, managed issuer, durable revocations, renewal, discovery; [servicecall](../internal/servicecall/README.md), [renewal tests](../internal/servicecall/security_renewal_test.go). Не завершены полный запуск providers, reload и production-приёмка. |
| Реестр, rollout, mounts и failover | 8 | 3 | Registry models, snapshots, durable registration publication, mount rewrite; [registry](../internal/registry/README.md), [mount tests](../internal/servicecall/mount_test.go). Admin mutation publication и полная failover/rollout приёмка остаются. |
| Admin API, аудит и управление | 10 | 1 | OpenAPI и durable mutation/operation/outbox primitives; [Admin contract](admin-openapi.yaml), [control state](../internal/controlstate/README.md). Нет законченного management listener/RBAC/операций и внешнего аудита. |
| Admin Web / BFF | 7 | 0 | Есть [schema конфигурации](admin-web.schema.json). Рабочая веб-консоль, OIDC/BFF и редактор прав в исходниках не обнаружены. |
| Хранилища и recovery | 8 | 2 | SQLite control/replay/revocations, migrations и recovery fences; [control state](../internal/controlstate/README.md). Обязательные PostgreSQL adapters, offline migration между backend и общий suite не завершены. |
| Публичный ingress и browser integration | 5 | 2 | [Loopback-профиль](public-http-milestone.md) поддерживает HTTPS→QUIC и HTTPS→WSS, защищённые SSE и WebSocket с квотой и отзывом. Остаются внешний strip, остальные публичные квоты, trusted proxies и браузерная приёмка. |
| Launcher, service-template и стенд | 5 | 2 | [Стенд](public-http-milestone.md) с явным provisioning поддерживает public-only и смешанный профили. Общий YAML launcher, JWT bootstrap и production acceptance остаются. |
| Эксплуатация, платформы и release acceptance | 5 | 1 | Есть CI definitions Linux/Windows и исторические native milestones. Не подтверждены текущая полная двухплатформенная приёмка, нагрузочные цели, metrics/audit wiring, runbooks и release artifacts; [критерии](acceptance-matrix.md). |

Более точное процентное обещание без декомпозиции оставшейся работы и измерения её сложности создавало бы ложную точность. Надёжнее выводы по воротам поставки:

| Этап ТЗ §7 | Статус | Что мешает закрыть |
| --- | --- | --- |
| 1. Контракты и основа | Историческая локальная приёмка зафиксирована 2026-11-21 | Изменённые позднее контракты требуют актуальных проверок; исторический результат не переносится автоматически на HEAD. |
| 2. QUIC | Значительная частичная реализация | Полный WebSocket/Hijacker и общая приёмка транспортных сценариев. |
| 3. WSS | Сквозной защищённый loopback-профиль | Совместимость HTTP/SSE/WS на полном наборе сценариев, проверка бюджетов под нагрузкой и восстановление подключения. |
| 4. Тестовая версия | Отдельные части реализованы, этап не принят | Оба транспорта, launcher, Admin API/Web/BFF, metrics, стенд, PostgreSQL, опубликованный SDK и полная приёмка. |
| 5. Production-релиз | Не принят | Полный профиль запуска и security/platform/storage/load/operations acceptance. |

Этапы перекрываются: часть работы этапа 4 уже выполнена до завершения 2–3. Поэтому «закрыт 1 из 5» нельзя переводить в 20% реализации. Опциональные расширения этапа 6 в оценку не входят.

## Проверки и доказательства

Локальное окружение: Linux amd64, Go 1.27.5. Исторические результаты относятся к указанным ревизиям и профилям. Production acceptance выполняется отдельно.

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
| CLI protected route и обе регрессии | PASS: три Linux CLI E2E, 18 проверок gateway, template race/vet, Windows cross-compile | Отдельные access и delegation JWT keys. Штатные 120s recovery barriers, SQLite user snapshots и recipient replay commits. Отказ по audience/actor/roles, несовпадению claims/headers и при отсутствии credentials. Сквозная публикация отзыва и ротация не выполнялись. |
| CLI issuer lifecycle | PASS: Linux E2E `--managed-jwks` и `--revocations`, gateway full, template race/vet, Windows cross-compile | Gateway в коммите с этой редакцией статуса и template `23e0429`. Реальная HTTPS-ротация delegation keys и mTLS публикация с durable receipt. Отзыв сохраняется после перезапуска обоих процессов со штатным recovery. Проверка ограничена loopback и короткими HTTP-обменами. |
| Durable issuer metadata и отзыв активного SSE | PASS: gateway full (18), Windows build/test compile | Gateway `358c56a`. SQLite checkpoint отвергает откат revision и потерю retirement после повторного открытия. SDK mTLS публикация закрывает отозванный подписанный HTTP/2 SSE-поток на gateway. Соседний поток остаётся доступен, повторного dispatch нет. Получатель в SSE-тесте контролируемый. |
| Публичное SSE в SDK | PASS: SDK full (11), Windows build/test compile | SDK `bd5635b`. Native reverse HTTP/3 и SQLite подтверждают закрытие конкретного SSE-потока после отзыва, по сроку и при потере свежести. Тест использует доверенный fixture вместо прикладного browser JWT и проверяет сохранение соседнего потока. Gateway и template используют прежние pins. |
| Защищённое публичное SSE в CLI | PASS: Linux E2E `--browser-sse` и `--protected`, gateway full (18), template race/vet, Linux/Windows SBOM, govulncheck, Windows build/test compile | Ревизии в срезе выше. После реального 120s recovery два HTTPS/HTTP/2 потока идут через reverse QUIC/HTTP3. Проверены JWT, роль, Origin, 404 без opt-in, отказ после отзыва и изоляция активного потока при mTLS-публикации `sid`. |
| Квота защищённого SSE в CLI | PASS: Linux E2E `--browser-sse`, gateway full (18), template race/vet, Linux/Windows SBOM и Windows build/test compile | SDK `42a807c`, template `3b2c768`. Публичный HTTP/2 возвращает `429` с `Retry-After: 1` при двух активных потоках одной сессии. Закрытие потока позволяет открыть новый, другая сессия сохраняет доставку. Оба сервиса прошли штатное окно recovery. |
| WSS и публичный WebSocket | PASS: `--browser-websocket`, `--websocket-drain`, `--websocket-service-drain`, `--websocket-service-drain-revoke` с `--transport wss`; `--browser-websocket` с QUIC | Пины и ревизии в срезе выше. Защищённый loopback-профиль, реальные TLS/SQLite и 120s recovery. Подписанный HTTPS-вызов идёт через тот же transport. Первый прогон отзыва при drain дошёл до очистки, но сервис завершился с кодом ошибки на дедлайне. После исправления перехода повтор с опубликованным SDK завершился успешно. |
| Восстановление WSS в пуле QUIC/WSS | PASS: Linux acceptance с `-race`, штатным 120s recovery и отдельным процессом шаблона | Gateway `30e5d40` и template `c86612f`. Новый handle того же экземпляра после разрыва TCP, доставка через QUIC во время повторного Upgrade и возвращение WSS в round-robin. Двухпроцессный CLI WSS также прошёл drain сервиса. |
| Отказы WSS Upgrade | PASS: три mTLS-прогона с `-race` и `GOWORK=off` | SDK `b0fd580`, gateway `b1a6326` и template `50d3aa4`. Повтор после 429/503 и остановка после 401/403. Метаданные тестового бинарника подтвердили опубликованный пин. |
| Большие загрузки в смешанном публичном пуле | PASS: `--mixed-upload`, регрессия `--protected` | CLI запускает gateway и две реплики. HTTP/1.1 с длиной и chunked framing доставляет по два тела 2 МиБ с проверкой SHA-256. Оба транспорта доказаны отдельными экземплярами. Профиль ограничен loopback. |
| Обрыв большой загрузки в публичном пуле | PASS: два Linux CLI-прогона с `--drop-upload-replica` | При потере QUIC и WSS после чтения 256 КиБ из 2 МиБ клиент получил HTTP 502. Прерванная операция вошла в обработчик один раз. После обрыва оставшаяся реплика обслужила новый POST. Профиль ограничен loopback. |
| Повторы на публичном HTTPS | PASS: пять race-прогонов | Входящий HTTP/1.1 keep-alive с потерей ответа источника и входящие HTTP/2 RST_STREAM/GOAWAY. Источник видит одну доставку в каждом сценарии. |
| Потеря ответа HTTPS-клиента SDK | PASS: восемь целевых race-прогонов | Проверены mTLS, подпись, полное получение запроса и один вызов обработчика при потере ответа. После `TransportFailure` проходит отдельный подписанный запрос. |
| HTTP retry faults по ТЗ §5.6 и §8.13.10 | PASS: локальные fault-тесты | TLS до отправки, HTTP/1.1 keep-alive, HTTP/2 reset/GOAWAY, QUIC reset после заголовков, части и полного тела, WSS до отправки и после тела. Ноль доставок до отправки или одна после начала. |
| Rollout с активной загрузкой в публичном пуле | PASS: Linux CLI `--rollout-upload-replica quic` и `wss` | SIGTERM после чтения 256 КиБ. Новые POST обслуживает готовая реплика, исходная завершает 2 МиБ с HTTP 200 и проверенным SHA-256. Один вход для исходного POST, штатный выход и возврат замены в пул после recovery. |
| Параллельная нагрузка во время rollout | PASS по доставке, два HTTP 502 при WSS drain | 4 324 POST и два контрольных POST на 2 МиБ через публичный HTTPS. Два ошибочных POST не вошли в обработчик, все успешные вошли ровно один раз. Задержки по четырём фазам приведены в [замерах](checks.md#параллельная-нагрузка-при-rollout). |
| WSS drain после исправления | PASS: оба направления rollout с опубликованным SDK | 4 332 POST под параллельной нагрузкой, HTTP 200 для всех, ноль повторов по журналам. WSS drain — 48 POST, p95 14,70 мс. |
| Смешанный rollout вне loopback | PASS: вывод QUIC и WSS на Linux/veth | Два network namespaces, 4 324 POST с HTTP 200 и два контрольных POST на 2 МиБ. Один вход на запрос. [Задержки и фазы](checks.md#нагрузочный-стенд-вне-loopback). |
| Смешанный rollout с контролируемым RTT | PASS: последовательные QUIC/WSS VM-прогоны при 10 мс | Отдельные гостевые ядра, 2 252 POST с HTTP 200, две контрольные загрузки, один вход на запрос. При 40 мс полный замер не получен. [Замеры и ограничения](checks.md#нагрузочный-стенд-с-контролируемым-rtt). |
| Native Windows, актуальный удалённый CI, PostgreSQL и load acceptance | Не выполнялись в этой оценке | Workflow definitions и исторические ссылки не подтверждают текущий полный профиль. |

Исходники тестов подтверждают наличие отдельных реальных интеграций: [public HTTPS→native tunnel](../internal/publichttp/tunnel_test.go), [SDK drain/readiness interoperability](../internal/transport/quictunnel/driver_test.go), [mTLS publication→synchronization](../internal/servicecall/publisher_client_test.go), [discovery с current grant/policy](../internal/servicecall/discovery_test.go). Существование этих тестов и успешный package run не означают прохождение всех 107 сценариев матрицы в полном профиле.

## Критический путь и критерии следующего milestone

1. **Воспроизводимый запуск QUIC + SQLite + обычный HTTP.** Loopback-профиль связывает public HTTPS и signed delivery с одним SDK handler, включает JWT для `/protected`, управляемый delegation JWKS и durable публикацию пользовательских отзывов. Следующий объём включает production issuer metadata, актуализацию прикладной политики и общий launcher.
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
