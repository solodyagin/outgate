# Сквозной стенд HTTPS → QUIC → handler

`public-http-milestone-v1` — явный ограниченный профиль для локальной проверки
работающих процессов gateway и service-template. Он обслуживает только
`GET /hello` через настоящий reverse HTTP/3. Все три слушателя привязываются
к loopback. У профиля отдельный installation JSON; production YAML он не принимает.
Запуск без команды не включает этот профиль и по-прежнему отказывает в запуске
неполного production gateway. CLI шаблона без команды сохраняет прежний local mode
и отказ полного production/development bootstrap.

## Воспроизводимая проверка

В соседних checkout gateway и service-template, без `go.work` и local `replace`:

```bash
# Из корня gateway. Скрипт сам собирает оба executable с GOWORK=off.
python3 -B tests/milestone_e2e.py --template ../outgate-service-template
```

Скрипт создаёт отдельную временную установку и тестовый CA. Он проверяет исходный
503 во время реального 120s replay recovery, затем 200 с телом
`Hello from Outgate service!`, отказ чужого CA и повреждённого credential,
отказ повторного provisioning и default production launch, 404 неизвестного
пути, 503 после отключения сервиса и завершение обоих процессов. Нужны свободные
loopback TCP/UDP порты, Go из go.mod и доступ к module cache/registry для первых
сборок. На Linux проверка занимает примерно 130 секунд. Native Windows runtime
приёмку этот Linux запуск не подтверждает.

Смешанный профиль проверяется тем же скриптом с `--mixed`:

```bash
python3 -B tests/milestone_e2e.py --mixed --template ../outgate-service-template
```

Скрипт собирает отдельного mTLS-клиента из `tests/testdata/milestone_caller`.
Успешные публичный GET и подписанный background GET к `/hello` получают ответ
одного обработчика через reverse HTTP/3. Проверка читает recipient SQLite
и подтверждает ровно одну запись `outgategateway` для `caller`. Она также
проверяет отказ при повторном caller nonce, неполной подписи, запрещённом
методе и отсутствии recipient replay DB. Маркер Outgate на публичном
слушателе отклоняется.

## Ручной запуск

Из родительского каталога соседних checkout на Linux/Bash:

```bash
# Каталог установки должен ещё не существовать; родительский каталог защитите
# правами оператора. OUTGATE_RUN — выбранный абсолютный путь к новой установке.
export OUTGATE_RUN="<absolute-new-installation-directory>"
(cd outgate-service-template && GOWORK=off go build -o ../service ./cmd/service)
(cd outgate && GOWORK=off go build -o ../gateway ./cmd/outgate)
./gateway provision-demo -dir "$OUTGATE_RUN" -service-binary ./service
```

В одном терминале:

```bash
./gateway serve-milestone -config "$OUTGATE_RUN/gateway.json"
```

В другом:

```bash
./service serve-milestone -config "$OUTGATE_RUN/service.json"
```

После штатного recovery barrier и получения сервисом свежего credential snapshot:

```bash
curl --cacert "$OUTGATE_RUN/ca.pem" https://127.0.0.1:18443/hello
```

Ожидаемый ответ — `Hello from Outgate service!`. До готовности маршрут возвращает
503. Неизвестные пути получают 404; SPA fallback здесь не включён. Для остановки
нажмите Ctrl+C в обоих терминалах. Адреса можно задать при provisioning через
`-https`, `-quic`, `-service-https`; только канонические loopback IP и ненулевые
порты. После изменения binary требуется новая установка: SHA-256 фактического
executable входит в grant и service installation; CLI сервиса проверяет его до
открытия stores. Provisioning никогда не перезаписывает существующий каталог.

На Windows соберите `gateway.exe` / `service.exe` из соответствующих checkout,
используйте абсолютный `$env:OUTGATE_RUN` и те же команды/flags в PowerShell.
Установите защищённые ACL родительского каталога до provisioning; POSIX mode 0700
не заменяет Windows ACL. Это инструкция запуска, а не утверждение native приёмки.

Для ручного смешанного запуска соберите дополнительный executable командой
`GOWORK=off go build -o ../caller ./tests/testdata/milestone_caller` из checkout
gateway и передайте `-caller-binary ./caller` при provisioning новой установки.
Команды запуска gateway и service те же. После готовности вызовите
`./caller "$OUTGATE_RUN" 127.0.0.1:19443` для проверки подписанного GET и отказов.

## Реальные authority и владение

Provisioner создаёт новый каталог 0700 и файлы 0600, настоящий краткоживущий CA,
разные gateway/service private keys, сертификат с SPIFFE service/instance identity
и SAN слушателей, два независимых HMAC key material, durable control/replay stores,
пустую deny-all межсервисную policy и pending registry snapshot. Grant связывает
`demo/demo-1`, `1.0.0`, `/hello`, preserve, SPKI, SHA-256 actual service artifact,
поколение 1 и срок 45 минут. CA signing key не сохраняется. Секрет grant записывается
один раз в защищённый файл и не выводится в stdout. Частично неудавшаяся установка
остаётся для диагностики; startup не ремонтирует и не инициализирует stores.

Gateway использует существующие SQLiteAdmissionSecurity, RegistrationOwner,
StateAdmission и keyring startup source. Runtime один владеет control/replay.
Публичная доставка проверяет durable internal-only policy и точную живую сессию.
После реальной готовности экземпляра явный installation plan активирует `/hello`:
кандидат с живыми handles → snapshot/revision/audit transaction → live publication.
Ошибка commit закрывает publication gate; процесс завершается, автоматического
повтора uncertain mutation или resync нет.

Сервис получает свежесть через существующий
`GET /outgate/revocations?scope=credential` с проверенным TLS 1.3, client certificate
и exact public grant ID. Read permission закреплено только за данным экземпляром;
endpoint повторно проверяет grant, SPKI, serial, revocations и source integrity.
Epoch recipient DB заранее закреплена из trusted installation epoch источника,
а не принимается из ответа сети. CredentialSynchronizer и отдельная durable
CredentialSQLite сохраняют permanent tombstones. Нет подмены свежести наличием
локальной конфигурации или успешным TLS handshake.

SDK QUICCredentialRevocations проверяет собственные и gateway credentials до
регистрации и на активном соединении; bounded security renewal шаблона использует
свежий credential grant check, исходный hard deadline и текущую session generation.
Handlers и callbacks завершаются до закрытия borrowed stores/sources.
Статическая пара cert/grant фиксируется на запуск; rotation требует завершения
старого процесса и нового явного deployment. Файлы и всё дерево каталогов должны
оставаться под контролем оператора; mode checks не создают filesystem sandbox.

## Границы базового профиля

В `public-http-milestone-v1` включён один обычный публичный handler. Signed delivery и исходящие межсервисные
вызовы не включены; пустая durable policy запрещает их на gateway, а handler
сервиса дополнительно отказывает подписанным запросам. `/protected` не публикуется.
Нет OIDC/JWT, user context, SSE, WebSocket, WSS, Admin API/Web, внешнего audit sink,
PostgreSQL, reload или полного production config coverage. Неизвестные installation
поля и неподдержанные профили отклоняются. Полный production launcher по-прежнему
требует `CheckProductionLaunch` и отдельную приёмку; этот стенд её не заменяет.

Профиль `mixed-http-milestone-v1` добавляет отдельные mTLS identity
`caller/caller-1` и HMAC caller key. Durable policy разрешает background
`caller → demo` для `GET` под `/hello`. Клиент получает публичный grant ID.
Provisioner сохраняет секрет QUIC-регистрации только для получателя.
Получатель использует закреплённые SPKI и serial gateway при QUIC admission и
доставке, собственное состояние регистрации и отдельный recipient replay
namespace с его 120s recovery barrier. Оба окна recovery идут параллельно при
запуске обоих процессов. Фильтр credential feed включает caller для проверки
его grant. Получатель проверяет route/method, текущую сессию, свой grant и
сертификат, gateway сертификат, caller grant и recipient HMAC key в
соответствующих ветках до вызова приложения. Signed и public HTTP exchanges
ограничены lease до 5s.

Политика получателя и ключи смешанного loopback-профиля закреплены при
установке на 45 минут. Получатель проверяет отзывы через mTLS feed.
Защищённый профиль включает JWT и позволяет при provisioning включить публичные SSE и WebSocket.

## Защищённый маршрут

`protected-http-milestone-v1` добавляет к смешанному профилю `GET /protected`.
Для новой установки передайте `-caller-binary` и все три параметра JWT:

```bash
./gateway provision-demo -dir "$OUTGATE_RUN" -service-binary ./service \
  -caller-binary ./caller -jwt-issuer https://issuer.example \
  -jwt-access-key ./access-public.pem -jwt-delegation-key ./delegation-public.pem
```

Файлы содержат разные RSA public keys в формате PKIX PEM `PUBLIC KEY`.
Профиль фиксирует ключи и точный HTTPS issuer на срок установки до пяти
минут. Для внешнего вызова сервис принимает `Authorization: Bearer …` с
`typ=at+jwt`, `alg=RS256`, `kid=access-1`, единственной `aud=demo`,
`client_id=browser` и claims `sub`, `sid`, `jti`, `roles`, `iat`, `exp`.
Сервис проверяет токен и отзывы, устанавливает SDK user context и требует
роль `reader`. Подставленные HTTP-заголовки пользователя прав не дают.

Для `caller → demo` gateway и получатель независимо проверяют стандартное
Outgate delegation JWT с `kid=delegation-1`, `aud=demo` и `act.sub=caller`.
Политика защищённого маршрута требует делегирования. Получатель применяет
ту же проверку роли после signed delivery admission и durable replay commit.
Проверки `sid`, `jti` и key ID используют SQLite gateway и отдельный
recipient user store с фильтрованной синхронизацией по mTLS. При потере
свежести user snapshot защищённый маршрут закрывается.

```bash
python3 -B tests/milestone_e2e.py --protected --template ../outgate-service-template
```

Скрипт создаёт ключи внешнего тестового issuer в отдельном временном каталоге.
Профиль ограничен loopback.

### Обновление ключей делегирования

При provisioning вместо `-jwt-delegation-key` передайте
`-jwt-delegation-jwks https://issuer.example/jwks -jwt-jwks-ca ./issuer-ca.pem`.
Gateway сохраняет снимок отдельного CA для исходящего HTTPS в каталоге установки.
Оба процесса загружают ключи при запуске и обновляют их через SDK раз в 30 секунд.
Снимок пригоден до 90 секунд с учётом срока доверия TLS. URL и CA заданы
оператором, единственный источник ключей делегирования для этой установки —
настроенный JWKS. Открытый ключ браузерных access JWT по-прежнему закреплён
отдельно. JWKS должен содержать только ключи делегирования.

```bash
python3 -B tests/milestone_e2e.py --managed-jwks --template ../outgate-service-template
```

Скрипт запускает HTTPS JWKS с отдельным тестовым CA, меняет ключ делегирования
и проверяет успешный подписанный вызов с новым ключом через оба процесса,
отказ для старого ключа и доступность браузерной ветки.

### Публикация отзывов

Передайте `-issuer-publisher-binary <publisher-executable>` при provisioning
защищённого профиля. Установка выдаёт отдельному principal `issuer/issuer-1`
mTLS certificate/key и grant ID. Файл `issuer-publisher.json` содержит authority,
grant ID, issuer, epoch и срок установки для SDK Publisher. Его собственный
фильтрованный `GET /outgate/revocations?scope=user` даёт текущий cursor для CAS.
`POST /outgate/session-revocations` принимает `sid` для заданного issuer и
`jti` для audience `demo`. Минимальный retention — срок установки плюс 30 секунд.
Отзыв signing key требует внешнего доказательства постоянного вывода ключа,
которое этот профиль не предоставляет. Production-публикация требует
отдельного доверенного источника durable issuer metadata и его актуальности.

```bash
python3 -B tests/milestone_e2e.py --revocations --template ../outgate-service-template
```

Проверка читает cursor с mTLS credentials publisher, публикует отзыв через SDK,
повторяет тот же UUID и получает исходный receipt. Gateway отклоняет подписанный вызов
отозванной сессии, а получатель закрывает её браузерный доступ после синхронизации.
Тот же отзыв действует после перезапуска обоих процессов и двух штатных окон
восстановления. Другая сессия сохраняет доступ.

### Публичный SSE

Передайте `-browser-sse` при provisioning защищённого профиля, чтобы опубликовать
`GET /protected/events`. Клиент открывает поток через `fetch` с
`Authorization: Bearer …` и `Accept: text/event-stream`. Если запрос содержит
`Origin`, шлюз принимает только origin установки. Сервис проверяет тот же JWT
и роль `reader`, передаёт SDK проверенные координаты сессии и отправляет
heartbeat раз в секунду с `Cache-Control: no-store`.

SDK удерживает до восьми таких потоков на экземпляр и до двух на проверенную
пару `issuer` и `sid`. При исчерпании квоты запрос получает `429` с
`Retry-After: 1`. Слот освобождается после завершения обработки потока.
SDK обновляет допуск по текущим отзывам и закрывает исходный HTTP/3 stream
при отзыве, истечении JWT или потере актуального security state. Установка
ограничена пятью минутами.
Для фактической публикации отзыва используйте отдельный issuer principal,
создаваемый параметром `-issuer-publisher-binary`.

```bash
python3 -B tests/milestone_e2e.py --browser-sse --template ../outgate-service-template
```

Скрипт запускает gateway и сервис, проверяет отказы без JWT, с неподходящей
ролью и чужим Origin. На одном публичном HTTPS/HTTP/2-соединении третий поток
той же сессии получает `429`, а другая сессия продолжает получать heartbeat.
После закрытия одного из двух потоков клиент открывает новый поток той же
сессии через reverse QUIC/HTTP3. mTLS-публикация отзыва закрывает оставшийся
поток выбранного `sid` и блокирует его повторное открытие. Соседняя сессия
продолжает получать события.

### Публичный WebSocket

При provisioning защищённого профиля передайте `-browser-websocket`, чтобы
включить `GET /protected/socket`. Публичному HTTPS Upgrade нужны HTTP/1.1,
точный `Origin` установки и access JWT с ролью `reader` в
`Authorization: Bearer …`. Шлюз выбирает и проверяет один маршрут, затем
открывает прикладной канал через QUIC CONNECT или WSS. Сервис завершает handshake и
запускает эхо-цикл на открытом соединении после возврата HTTP-обработчика.

SDK допускает до двух открытых потоков на пару `issuer` и `sid` и до восьми на
экземпляр. Если включены оба маршрута, квота общая для SSE и WebSocket. При
исчерпании квоты handshake получает `429` и `Retry-After: 1`. Закрытие
освобождает слот, а опубликованный отзыв завершает соединения выбранной сессии.
Эхо-маршрут принимает WebSocket-сообщения до 1 КиБ.

```bash
python3 -B tests/milestone_e2e.py --browser-websocket --template ../outgate-service-template
```

Скрипт запускает gateway и сервис, дожидается штатного recovery и проверяет
HTTPS Upgrade, передачу WebSocket-кадров после возврата обработчика, квоту,
повторное подключение после закрытия и mTLS-публикацию отзыва. Другая сессия
продолжает обмениваться сообщениями после отзыва.

### Остановка шлюза с открытыми WebSocket

Запустите на Linux из корня gateway.

```bash
python3 -B tests/milestone_e2e.py --websocket-drain --template ../outgate-service-template
```

После штатного recovery клиент занимает оба слота сессии и посылает шлюзу
`SIGTERM` через сценарий стенда. Новые публичные Upgrade получают `503`.
Два уже открытых WebSocket продолжают обмен по туннелю, пока действует
допуск сессии. Шлюз оставляет mTLS-источники допуска доступными в течение
30-секундного окна. По его истечении шлюз принудительно закрывает оба
соединения и дожидается завершения прокси и очистки туннеля. Шаблон сервиса при
остановке проверяет, что пул сессионных слотов опустел после завершения SDK.

### Остановка сервиса с открытыми WebSocket

```bash
python3 -B tests/milestone_e2e.py --websocket-service-drain \
  --template ../outgate-service-template
```

В этом сценарии `SIGTERM` получает сервис. Он сообщает шлюзу о переходе в
drain. Новые Upgrade получают `503`, а открытые WebSocket продолжают обмен
до 30-секундного дедлайна. Сервис продолжает обновлять допуски транспорта
и сессии до закрытия. Срок отдельной проверки и дедлайн остановки учитываются
независимо. Сервис закрывает соединения и проверяет освобождение слотов.
Шлюз продолжает отвечать и возвращает `503` после отключения сервиса.

`--sdk-worktree` позволяет проверить текущий checkout SDK до публикации.
Сценарий создаёт временный Go workspace для сборки. Обычный запуск использует
версии, закреплённые в `go.mod`.

### Отзыв сессии во время остановки сервиса

```bash
python3 -B tests/milestone_e2e.py --websocket-service-drain-revoke \
  --template ../outgate-service-template
```

После `SIGTERM` сервиса клиент проверяет отказ новых Upgrade и обмен по
открытым WebSocket. Примерно через шесть секунд после начала остановки
тестовый issuer публикует отзыв одного `sid` по mTLS. Сценарий проверяет,
что оба его соединения закрываются в течение восьми секунд после публикации.
WebSocket другой сессии продолжает обмен до общего 30-секундного дедлайна.
Сервис проверяет, что после остановки ни один слот не остался занят.

### Повторение сценариев на WSS

Параметр `-wss` при provisioning защищённого профиля выбирает WSS на
service HTTPS listener. Шлюз проверяет TLS identity и deployment grant до
ответа `101`. Порт, пути и авторизация публичного клиента заданы тем же
профилем, что и для QUIC.

```bash
python3 -B tests/milestone_e2e.py --transport wss --browser-websocket
python3 -B tests/milestone_e2e.py --transport wss --websocket-drain
python3 -B tests/milestone_e2e.py --transport wss --websocket-service-drain-revoke
```

### Большие загрузки через смешанный транспортный пул

Параметр `-mixed-upload` при provisioning защищённого loopback-профиля добавляет
`POST /upload`. Первая реплика `demo-1` использует QUIC, вторая `demo-2`
использует WSS. У реплик отдельные сертификаты, grants и локальные SQLite
хранилища. Конфигурация второй реплики находится в `wss-replica/service.json`.

Обработчик принимает до 16 МиБ и возвращает идентификатор реплики, размер тела и
SHA-256. Скрипт `tests/milestone_e2e.py --mixed-upload` проверяет загрузку 2 МиБ
через каждый транспорт при обоих вариантах HTTP/1.1 framing. С опцией
`--drop-upload-replica quic` или `wss` сценарий завершает выбранную реплику
после чтения части тела. По уникальному токену прерванного POST проверяется
однократная доставка в обработчик, а отдельный POST проходит через оставшуюся
реплику. [Команды прогона](checks.md#большие-загрузки-через-публичный-https-cli)

Опция `--rollout-upload-replica quic` или `wss` проверяет rolling restart
в том же deployment. Выбранная реплика уходит в drain по SIGTERM после чтения
части тела. Оставшаяся реплика принимает новые POST, а исходная дочитывает
полное тело и отвечает до остановки. Замена с тем же instance ID и transport
возвращается в round-robin после собственного 120-секундного SQLite recovery.
[Команды прогона](checks.md#большие-загрузки-через-публичный-https-cli)

При service-origin WSS drain уже отправленные `request_start` сохраняют
обработчик до границы `drain_ack` и обычных проверок доступа. Если выбранная
реплика сообщила о drain до отправки `request_start`, шлюз исключает её и
один раз выбирает готовый экземпляр той же версии с той же ревизией маршрута,
заново проверяет доступ и передаёт исходное непрочитанное тело. Ошибка после
отправки или неопределённый результат записи завершает запрос без повторной
доставки. [Нагрузочный сценарий](checks.md#параллельная-нагрузка-при-rollout)

Для нагрузочной проверки вне loopback смешанный профиль поддерживает
явный opt-in `-private-network` вместе с `-mixed-upload`. Все три
слушателя должны использовать один конкретный частный IPv4-адрес.
Проверочный сценарий помещает шлюз в отдельную network namespace и
подключает его к клиенту и сервисам через veth. [Команды и схема стенда](checks.md#нагрузочный-стенд-вне-loopback)

Общий прогресс и точные результаты описаны в [статусе реализации](implementation-status.md).
