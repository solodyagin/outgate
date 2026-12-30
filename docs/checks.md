# Локальные проверки с кратким выводом

Из корня checkout (Python 3.12+, Go из `go.mod`):

```bash
python3 -B tests/check.py package ./internal/registry
python3 -B tests/check.py contracts
python3 -B tests/check.py full
python3 -B tests/check.py full --plan
```

В Windows используйте `python` вместо `python3`. Скрипт работает и при запуске из другого каталога: команды выполняются от корня его repository. Он использует только Python standard library, всегда задаёт `GOWORK=off` и возвращает ненулевой exit code при первой неуспешной команде. Новых dependencies нет. CI по-прежнему выполняет существующие проверки; Python unit tests объединены в discovery `test_*.py`, включая тесты нового runner.

| Режим | Область |
|---|---|
| `package ./path [./other]` | Go tests и vet только явно перечисленных пакетов; на Linux tests с `-race` |
| `contracts` | Protocol fixtures, schema, Admin OpenAPI, config, credentials и discovery validators |
| `full` | Contracts, все Python unit tests, tracked-path check, module integrity, SBOM, все Go tests/vet; отдельный pinned dependency module test/vet/SBOM с `CGO_ENABLED=0` |
| `--plan` | Показать точные команды и рабочие каталоги без выполнения и создания логов |

На Linux `full` запускает race tests; на других ОС — обычные tests. Race detector требует подходящего C toolchain. Gateway validators требуют установленных зависимостей: `python3 -m pip install -r tests/requirements-contracts.txt`. Скрипт ничего не устанавливает автоматически. При заполненном module cache можно задать `GOPROXY=off`; скрипт сохраняет это окружение. Первичная загрузка модулей может потребовать сеть.

Каждая команда пишет полный stdout/stderr в отдельный файл нового системного временного каталога. В консоли — начало и PASS/FAIL; при ошибке — последние до 20 строк из последних 8 КБ лога и его путь. Логи сохраняются после завершения: при необходимости найдите в них конкретный test/error через `rg`, не выводя всё содержимое. Временные каталоги удаляются вручную или системной очисткой; в публикуемых отчётах указывайте назначение лога без персональных путей.

## Что остаётся обязательным

- Во время реализации используйте целевой режим; перед завершением выполните обязательный набор из `AGENTS.md`. `package` не заменяет итоговые проверки, `full` не означает production/release acceptance.
- Для parser/wire изменений — негативные и граничные тесты, golden bytes, при необходимости fuzz; синхронизация контракта gateway/SDK остаётся отдельным шагом.
- Windows build и test compile выполняются отдельно с `GOWORK=off GOOS=windows GOARCH=amd64`, `go build ./...` и `go test -c` для затронутых пакетов с выводом в системный временный каталог. Native Windows runtime acceptance требует реального Windows запуска. Все платформенные статусы привязывайте к проверенному revision.
- Privacy scanner читает tracked файлы. Новые файлы отдельно просмотрите до добавления в Git; `full` сам не добавляет их в index. После staging scanner охватывает и их. Он ищет распространённые домашние пути, а не все персональные данные.
- Успешный прогон не нужно повторять без новых изменений, failures или неразрешённой неопределённости. В ответе достаточно области, результата и существенных ограничений; полные логи остаются для диагностики.

## Смешанная маршрутизация QUIC и WSS

```bash
GOWORK=off go test -race -v -tags=outgate_acceptance ./internal/transport/quictunnel -run '^TestMixedTransportRoundRobinAndSlowWSS$'
```

Этот Linux-прогон использует loopback QUIC, WSS с mTLS и SQLite со штатным 120-секундным окном восстановления. Он проверяет round-robin двух реплик одного сервиса, доставку SSE и прогресс управляющего канала при исчерпанном окне соседнего WSS-ответа, очистку после отмены и доступность маршрута после отключения WSS. Запускайте его отдельно от быстрого набора `full`.

Для проверки автоматического переподключения клиента из соседнего checkout service-template:

```bash
GOWORK=off go test -race -v -tags=outgate_acceptance ./internal/transport/quictunnel -run '^TestMixedTransportWSSReconnect$'
```

Для другого расположения шаблона задайте `OUTGATE_TEMPLATE_CHECKOUT`. Прогон собирает тестовый процесс из шаблона и дополнительно проверяет резкий обрыв TCP, работу маршрута через QUIC во время повторного Upgrade и возврат той же WSS-реплики в round-robin с новым session handle.

## Отказы WSS Upgrade и переподключение

Из каталога с соседними checkout запустите тест шаблона с закреплённым SDK.

```bash
GOWORK=off go -C outgate-service-template test -race \
  -tags=outgate_acceptance ./internal/app -run '^TestMilestoneWSSUpgradeRetry$'
```

Тест поднимает mTLS listener и подтверждает повтор после `429` и `503`, остановку после `401` и `403` и итоговую ошибку безопасности.

## Загрузка HTTP-тела по WSS

Из каталога с соседними checkout:

```bash
GOWORK=off go -C outgate-sdk test -race ./transport/wss \
  -run '^(TestEarlyResponseStopsWSSUpload|TestLargeWSSUploadBackpressure|TestWSSRejectsAmbiguousUploadFraming)$'
```

Тесты используют HTTPS reverse proxy и обратный WSS с mTLS. Они проверяют потоковые тела с заданной длиной и chunked framing, заполнение окна, прогресс соседнего запроса и drain, отмену запроса при раннем ответе и отказ при неоднозначном framing.

## Большие загрузки через публичный HTTPS CLI

Из корня шлюза, с соседним checkout шаблона:

```bash
GOWORK=off python3 -B tests/milestone_e2e.py --mixed-upload
GOWORK=off python3 -B tests/milestone_e2e.py --mixed-upload --drop-upload-replica quic
GOWORK=off python3 -B tests/milestone_e2e.py --mixed-upload --drop-upload-replica wss
GOWORK=off python3 -B tests/milestone_e2e.py --mixed-upload --rollout-upload-replica quic
GOWORK=off python3 -B tests/milestone_e2e.py --mixed-upload --rollout-upload-replica wss
```

Сценарий собирает CLI с закреплённым SDK, создаёт loopback-установку и запускает
шлюз и две реплики одного сервиса. После штатного 120-секундного восстановления
отправляет через публичный HTTPS по две загрузки размером 2 МиБ с
`Content-Length` и с chunked HTTP/1.1. Для каждого вида framing проверяет
идентификаторы QUIC- и WSS-реплик, полный размер и SHA-256 на стороне обработчика.

С `--drop-upload-replica` клиент приостанавливает POST на 2 МиБ после первых
256 КиБ. Сценарий подтверждает чтение этих байтов по журналу приложения и
принудительно завершает процесс выбранной реплики. Клиент ожидает HTTP 502
или HTTP 504 при истечении тайм-аута QUIC,
после чего отдельный POST проверяет доступность оставшейся реплики.
После остановки стенда журналы должны показать ровно один вход в обработчик
с токеном прерванного POST, на завершённой реплике.

С `--rollout-upload-replica` сценарий посылает SIGTERM выбранной реплике
после подтверждённого чтения первых 256 КиБ. Пока исходный POST удерживается
открытым, три последовательных новых POST должны пройти через готовую
соседнюю реплику. Затем клиент отправляет оставшиеся байты и проверяет HTTP
200, идентификатор исходной реплики, размер 2 МиБ и SHA-256. Проверяется
чистое завершение процесса и возвращение обеих реплик в распределение
запросов после запуска замены с теми же параметрами и прохождения её
собственного 120-секундного SQLite recovery. По журналам всех процессов за весь прогон проверяется ровно один вход в обработчик для
исходного POST.

### Параллельная нагрузка при rollout

Из корня шлюза:

```bash
GOWORK=off python3 -B tests/milestone_e2e.py --mixed-upload --rollout-upload-replica quic --rollout-load
GOWORK=off python3 -B tests/milestone_e2e.py --mixed-upload --rollout-upload-replica wss --rollout-load
```

Четыре клиента начинают каждый пакет из четырёх POST по 64 КиБ одновременно.
Интервал пакетов составляет не менее 250 мс, поэтому максимальная
интенсивность составляет около 16 запросов в секунду. Для каждого POST
создаётся новое HTTPS-соединение. Замер охватывает TLS, отправку тела и
полное чтение ответа. Фазы `baseline`, `drain`, `recovery` и `rejoined`
выводят число запросов, HTTP-статусы или классы клиентских ошибок,
получателей и p50/p95/p99/max методом ближайшего ранга. В recovery входит
пакет с первым ответом замены. Длинный контрольный POST на 2 МиБ отдельно
проверяется на целостность и однократную доставку.

У каждого измеряемого POST свой токен. После остановки стенда токены
сопоставляются с входами в обработчик в журналах обеих реплик, включая
процесс замены. Успешный ответ требует ровно одного входа на реплику из
квитанции. Для ошибочного запроса также проверяется отсутствие повторной
доставки. Значения задержек характеризуют loopback-стенд и заданный профиль
нагрузки.

Результаты двух Linux-прогонов с опубликованным SDK `4a49e0f`.
Задержки в мс, включая ошибочные ответы.

| Выводимая реплика | Фаза | POST | Ошибки | p50 | p95 | p99 | max |
|---|---|---:|---:|---:|---:|---:|---:|
| QUIC | baseline | 48 | 0 | 10,40 | 14,60 | 18,28 | 18,28 |
| QUIC | drain | 48 | 0 | 16,75 | 26,71 | 27,39 | 27,39 |
| QUIC | recovery | 2 004 | 0 | 22,26 | 28,70 | 34,82 | 76,34 |
| QUIC | rejoined | 48 | 0 | 18,51 | 23,69 | 24,94 | 24,94 |
| WSS | baseline | 48 | 0 | 9,93 | 14,12 | 14,96 | 14,96 |
| WSS | drain | 48 | 2 (HTTP 502) | 11,31 | 17,79 | 18,28 | 18,28 |
| WSS | recovery | 2 032 | 0 | 16,39 | 24,04 | 27,95 | 54,31 |
| WSS | rejoined | 48 | 0 | 11,91 | 15,92 | 16,05 | 16,05 |

Первый ответ замены получен через 126,20 с для QUIC и через 127,95 с
для WSS с момента запуска её процесса. QUIC-прогон доставил все 2 148 POST.
Из 2 176 POST WSS-прогона 2 174 доставлены, два ответа HTTP 502 не имеют
записей о вызове обработчика. По 4 322 успешным квитанциям записано ровно
по одному входу на указанной реплике. Повторных доставок и несовпадений
квитанций с журналами нет. Оба контрольных POST на 2 МиБ прошли с одним
входом в обработчик. При диагностическом повторе оба исторических HTTP 502
соответствовали `ErrQuiescing`: WSS уже запрещал новые потоки, пока точный
маршрут ещё мог ссылаться на дренируемый экземпляр.

После исправления прогон требует ноль ошибочных ответов. Отдельные
регрессионные тесты проверяют сохранение тела до отправки WSS
`request_start`, переназначение с повторной авторизацией и запрет
переназначения после отправки или при смене ревизии.

```bash
# SDK
GOWORK=off go test -race ./transport/wss -run TestDrainRejectionPreservesUnsentHTTPBody -count=8
# Gateway
GOWORK=off go test -race ./internal/publichttp -run TestPublicPostReassignsOnlyAfterConfirmedPreSendWSSDrain -count=8
```

Итоговые повторы с опубликованным SDK `3f4d1ab` и тем же профилем нагрузки:

| Выводимая реплика | Фаза | POST | Ошибки | p95, мс | p99, мс |
|---|---|---:|---:|---:|---:|
| QUIC | baseline | 48 | 0 | 19,29 | 21,54 |
| QUIC | drain | 48 | 0 | 45,51 | 50,90 |
| QUIC | recovery | 2 016 | 0 | 20,66 | 24,29 |
| QUIC | rejoined | 48 | 0 | 19,07 | 21,70 |
| WSS | baseline | 48 | 0 | 16,20 | 16,34 |
| WSS | drain | 48 | 0 | 14,70 | 15,41 |
| WSS | recovery | 2 028 | 0 | 15,76 | 17,94 |
| WSS | rejoined | 48 | 0 | 14,69 | 15,49 |

Все 4 332 POST получили HTTP 200. Журналы подтвердили один вход в
обработчик для каждого токена и совпадение с каждой квитанцией.
Оба контрольных POST на 2 МиБ также завершились один раз. Первые ответы
замены пришли через 126,81 с (QUIC) и 128,27 с (WSS). Ещё один прогон WSS
с локальным SDK прошёл без ошибок и повторов для 2 164 POST.

### Нагрузочный стенд вне loopback

Из корня шлюза, с соседним checkout шаблона, Linux, `iproute2`,
`unshare` и `nsenter`. Нужна поддержка непривилегированных user namespaces.
Go и закреплённые зависимости должны быть в локальном кэше до запуска.

```bash
GOWORK=off go mod download
GOWORK=off go -C ../outgate-service-template mod download
bash tests/milestone_private_network.sh quic
bash tests/milestone_private_network.sh wss
```

Шлюз слушает `10.203.0.1` в своей network namespace. Клиент и оба
процесса сервиса находятся в другой namespace на `10.203.0.2`.
Прямой маршрут по veth переносит публичный HTTPS, reverse QUIC,
reverse WSS и service mTLS. Сценарий печатает маршруты в обе стороны.
Стандартные порты стенда остаются внутри двух namespaces без маршрута
по умолчанию. TLS проверяет IP SAN выданного сертификата, а отдельная
проверка отклоняет клиент без доверенного CA.

Сценарий повторяет те же четыре фазы и профиль из четырёх клиентов по
64 КиБ на POST. Отдельный POST на 2 МиБ остаётся открытым до
переключения новых запросов на готовую реплику. Журналы сверяются по
уникальным токенам по окончании каждого прогона. Замер характеризует
сеть veth между процессами на одном Linux-хосте.

Результаты двух Linux-прогонов с опубликованным SDK `3f4d1ab`.
Задержки в мс, включая TLS, отправку и чтение ответа.

| Выводимая реплика | Фаза | POST | Ошибки | p50 | p95 | p99 | max |
|---|---|---:|---:|---:|---:|---:|---:|
| QUIC | baseline | 48 | 0 | 12,02 | 16,36 | 16,43 | 16,43 |
| QUIC | drain | 48 | 0 | 15,73 | 23,76 | 25,02 | 25,02 |
| QUIC | recovery | 2 020 | 0 | 21,79 | 27,08 | 30,90 | 64,75 |
| QUIC | rejoined | 48 | 0 | 19,20 | 22,80 | 23,25 | 23,25 |
| WSS | baseline | 48 | 0 | 12,06 | 15,88 | 16,69 | 16,69 |
| WSS | drain | 48 | 0 | 11,42 | 13,31 | 14,34 | 14,34 |
| WSS | recovery | 2 016 | 0 | 16,67 | 22,75 | 26,30 | 43,40 |
| WSS | rejoined | 48 | 0 | 11,85 | 15,36 | 16,20 | 16,20 |

Все 4 324 коротких POST получили HTTP 200. Для каждого токена проверен
ровно один вход в обработчик на реплике из квитанции. Два контрольных
POST на 2 МиБ завершились один раз с проверкой SHA-256. Первый ответ от
замены пришёл через 126,71 с при выводе QUIC и через 126,44 с при выводе WSS.

## Повторы через публичный HTTPS

```bash
GOWORK=off go test -race ./internal/publichttp -run 'TestFrontend(NoReplay|HTTP2Reset)' -count=5
```

На повторно используемом входящем HTTP/1.1-соединении проверяются GET, HEAD,
OPTIONS и POST с `Idempotency-Key` и доступным `GetBody`. HTTPS-источник
принимает запрос на новом соединении и закрывает его до ответа. Клиент
получает HTTP 502, а обработчик источника видит один вызов.

На публичном HTTP/2 проверяются реальные кадры `RST_STREAM` и `GOAWAY`.
В первом случае отменяется исходящий запрос, а новый поток того же соединения
обслуживается. Во втором штатная остановка шлюза сохраняет уже принятый
поток до ответа. Для каждой операции проверяется один вызов источника.
Участок от шлюза до источника использует одноразовое HTTPS/HTTP/1.1.

## Потеря ответа на подписанный HTTPS-запрос SDK

Из корня SDK:

```bash
GOWORK=off go test -race ./client -run 'TestServiceHTTP(NoRedirect|DoesNotReplaySigned)' -count=8
```

Проверка использует штатный `ServiceHTTPClient` с TLS 1.3 и mTLS.
Обработчик проверяет подпись и получает GET, HEAD, OPTIONS или POST целиком,
затем обрывает соединение до отправки ответа. У исходного POST есть
`Idempotency-Key` и `GetBody`. SDK возвращает `TransportFailure`, обработчик
видит ровно один вход для операции, а следующий отдельный подписанный
запрос проходит через тот же клиент.

## Матрица обрывов HTTP по ТЗ

ТЗ §5.6 допускает новую попытку соединения до передачи первого байта запроса.
После начала передачи повтор запрещён. В таблице «до отправки» относится
к проверяемому участку: например, при HTTP/2 reset публичный шлюз уже принял
заголовки, но ещё ничего не отправил источнику. [ТЗ §5.6 и §8.13.10](requirements.md)

| Участок | До отправки на проверяемом участке | После начала отправки |
|---|---|---|
| Публичный HTTP/1.1 → HTTPS-источник | Обрыв TLS на стороне источника при переиспользованном входящем соединении. HTTP 502 и ноль вызовов операции. | Источник теряет ответ после GET, HEAD, OPTIONS или POST с `GetBody` и `Idempotency-Key`. HTTP 502 и один вызов на запрос. |
| Публичный HTTP/2 → HTTPS-источник | `RST_STREAM` в шлюзе на этапе readiness. Ноль вызовов операции. | `RST_STREAM` после заголовков или после передачи части POST отменяет запрос на источнике. `GOAWAY` при drain сохраняет уже принятый поток. По одному вызову. |
| Подписанный HTTPS-клиент SDK | Сервер закрывает соединение на ClientHello. `TransportFailure`, ноль вызовов операции и ноль обращений к `GetBody`. | Сервер проверяет подпись и mTLS, получает запрос целиком и теряет ответ. `TransportFailure` и один вызов для GET, HEAD, OPTIONS и POST. |
| QUIC / HTTP/3 | Обрыв зарегистрированной сессии до запроса. Ноль выделенных ID, вызовов и обращений к `GetBody`. | Удалённый reset после заголовков GET, HEAD, OPTIONS, части тела POST или полного тела POST. Один вызов, ноль обращений к `GetBody`, следующий поток проходит. |
| WSS | Обрыв зарегистрированной сессии до POST. Ноль вызовов и обращений к `GetBody`. | Обрыв после полного POST в тесте SDK и после 256 КиБ из 2 МиБ в публичном смешанном пуле. Один вызов. |

Из корня шлюза и SDK соответственно:

```bash
GOWORK=off go test -race ./internal/publichttp -run 'TestFrontend(OriginHandshake|NoReplay|HTTP2Reset)' -count=5
GOWORK=off go test -race ./client ./transport/quichttp ./transport/wss \
  -run 'Test(ServiceHTTPHandshakeDisconnect|ServiceHTTPDoesNotReplaySigned|ClosedQUICSession|ResetNeverRetries|WSSDisconnectDoesNotReplay)' -count=8
```

Неопределённый результат DB commit ведётся отдельно от транспортных обрывов.
`TestActivationLostCommitResultResyncsCommittedCandidate` проверяет сверку
фактически сохранённого изменения перед открытием маршрута.
`TestSDKPublisherLostCommittedReceiptRequiresExactManualRetry` проверяет
явную повторную отправку управляющей операции с тем же operation ID по
§3.23. Эти проверки не дают разрешения на повтор бизнес-запроса.

## Обязательные правила и прямые команды

- Из корня: `python3 tests/fixtures/protocol/v1/verify.py`.
- Gateway transport/dependencies: `GOWORK=off go mod verify`, `python3 -B tests/verify_sbom.py`, `GOWORK=off go test -race ./...`, `GOWORK=off go vet ./...`; Windows build/test compile проверяйте отдельно. SDK revision и compiled test inventory должны совпадать с закреплённым module graph, без local replace.
- Проверка домашних путей в отслеживаемых текстовых файлах: `python3 -B tests/check_local_paths.py`; её тесты: `python3 -B -m unittest discover -s tests -p 'test_check_local_paths.py'`. Проверка выполняется в CI на Linux/Windows, читает рабочие версии файлов из `git ls-files` и сообщает только файл/строку. Новые файлы охватываются после добавления в Git. Это проверка распространённых форм домашних путей, не универсальный поиск персональных данных или проверка истории Git; прочие персональные и временные пути проверяйте при review.
- SDK (из отдельного checkout, например `../outgate-sdk/`): `GOWORK=off go test -race ./...` и `GOWORK=off go vet ./...`.
- Для protocol/parser изменений добавляйте негативные и граничные тесты, сверку существующих golden bytes и при необходимости fuzz targets.
- Проверяйте Windows compile отдельно; cross-compile не объявляйте native Windows runtime-проверкой.
- Не создавайте обязательный go.work/локальные replace в публикуемых модулях. Команды без сети должны работать без registry для частей, использующих только standard library.
