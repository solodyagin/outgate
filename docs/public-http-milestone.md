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

## Границы профиля

Включён один обычный публичный handler. Signed delivery и исходящие межсервисные
вызовы не включены; пустая durable policy запрещает их на gateway, а handler
сервиса дополнительно отказывает подписанным запросам. `/protected` не публикуется.
Нет OIDC/JWT, user context, SSE, WebSocket, WSS, Admin API/Web, внешнего audit sink,
PostgreSQL, reload или полного production config coverage. Неизвестные installation
поля и неподдержанные профили отклоняются. Полный production launcher по-прежнему
требует `CheckProductionLaunch` и отдельную приёмку; этот стенд её не заменяет.

Gateway использует SDK pin из своего go.mod; template — pin из своего go.mod.
Они проверяются совместно как опубликованные зависимости, без подмены соседним
SDK checkout. Общий прогресс и точные результаты — в
[implementation-status.md](implementation-status.md).
