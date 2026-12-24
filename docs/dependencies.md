# Зависимости транспорта и хранилищ

Версии закреплены в gateway и отдельном тестовом модуле с Go 1.27.5. Gateway transport boundary подключает опубликованный SDK `v0.0.0-20261224102443-784cb2198868` (`quiccontrol`/`quichttp`/`quicsession`/`sessionstate`) и `quic-go v0.65.0` с security pins `x/net`/`x/crypto`. Gateway/SDK ordinary HTTP/3 проверены на реальном mTLS connection; service-side control/readiness/graceful cleanup проверяется совместно с BoundSession. SDK public Client lifecycle/reconnect использует явный Connect callback; встроенный QUIC credential/dial adapter поддерживает static/callback/file snapshots и proactive renewal с bounded drain/actual cleanup; ordinary background ServiceHTTPClient реализован в SDK; NewServiceRequest/discovery helper подключён; Выделенный service listener подключает проверку подписанной доставки/JWT и SQLite replay из SDK. Gateway registration использует явное SDK RenewSecurity и bounded controller с real control/replay health; hard credential/legacy/drain сроки не продлеваются. Публичный WebSocket Upgrade использует внутренний QUIC CONNECT на защищённом стенде. Полный production launcher и Admin mutation publication остаются в работе. [Gateway go.mod](../go.mod), [тестовый go.mod](../tests/dependencies/go.mod), [тестовый go.sum](../tests/dependencies/go.sum).

Gateway compiled test inventory хранится в [docs/sbom.cdx.json](sbom.cdx.json) и сверяется `python3 -B tests/verify_sbom.py` из корня на Linux/Windows amd64. В нём закреплены compiled external modules по каждой ОС и Go stdlib; тексты лицензий MIT/BSD-3-Clause находятся в `third-party/`. Это отдельный inventory от transport/storage smoke module и будущего release binary. `go mod verify`, race/vet и vulnerability scan проверяют текущий граф; изменение SDK revision требует синхронного обновления обоих test inventories.

| Назначение | Версия | Лицензия модуля | Основание выбора |
| --- | --- | --- | --- |
| Startup YAML | `go.yaml.in/yaml/v3 v3.0.6` | MIT AND Apache-2.0 | Поддерживаемая ветка YAML org; node API позволяет проверить duplicate/non-string keys и запретить aliases/tags до преобразования. Собственное разрешение scalar types соответствует offline fixtures. [Upstream](https://github.com/yaml/go-yaml/tree/v3.0.6). |
| JSON Schema | `github.com/santhosh-tekuri/jsonschema/v6 v6.0.3` | Apache-2.0 | Draft 2020-12, локально embedded нормативная schema, внешние загрузки запрещены. [Upstream](https://github.com/santhosh-tekuri/jsonschema/tree/v6.0.3). |
| Schema regex | `github.com/dlclark/regexp2 v1.12.0` | MIT | ECMAScript lookahead из нормативных patterns без изменения schema; 50ms per-match timeout, любое regex failure отклоняет весь документ. [Upstream](https://github.com/dlclark/regexp2/tree/v1.12.0). |
| QUIC и HTTP/3 | `github.com/quic-go/quic-go v0.65.0` | MIT | `Transport.NewClientConn` и `Server.ServeQUICConn` использованы для reverse HTTP/3 на одном QUIC-соединении в Linux spike. [HTTP/3 API](https://pkg.go.dev/github.com/quic-go/quic-go@v0.65.0/http3), [релиз](https://github.com/quic-go/quic-go/releases/tag/v0.65.0). |
| WSS | `github.com/coder/websocket v1.8.15` | ISC | Публичный API поддерживает ограничение сообщения, контексты чтения и записи, явный subprotocol и отключение compression. Тест проверяет бинарное сообщение через TLS 1.3. [API](https://pkg.go.dev/github.com/coder/websocket@v1.8.15). |
| SQLite | `modernc.org/sqlite v1.62.0`, движок 3.54.1 | BSD-3-Clause, лицензии встроенных компонентов отдельно | `database/sql` driver собирается при `CGO_ENABLED=0` для Linux и Windows amd64. Тест проверяет WAL/FULL на двух соединениях, видимость commit и уникальность ключа. Для этой версии закреплён `modernc.org/libc v1.80.1`. [Документация драйвера](https://pkg.go.dev/modernc.org/sqlite), [релиз SQLite](https://sqlite.org/releaselog/3_54_1.html). |
| PostgreSQL | `github.com/jackc/pgx/v5 v5.13.0` | MIT | Отдельный `pgx.Conn` предусмотрен для control owner lock, а `pgxpool` для ограниченных пулов остальных операций. Тест проверяет `verify-full`, CA, имя сервера, отсутствие fallback и параметры пула. [pgconn API](https://pkg.go.dev/github.com/jackc/pgx/v5@v5.13.0/pgconn), [релиз](https://github.com/jackc/pgx/releases/tag/v5.13.0). |

В будущей конфигурации PostgreSQL приложение задаёт минимальную версию TLS через `TLSConfig.MinVersion`, а `min_protocol_version` pgx относится к версии самого PostgreSQL-протокола. Адаптеру предстоит принимать параметры из проверенной конфигурации gateway и исключать неявные host/fallback и ambient libpq-настройки. Поддерживаемые версии сервера PostgreSQL закрепляются после испытаний с реальными экземплярами. [Настройки pgx](https://pkg.go.dev/github.com/jackc/pgx/v5@v5.13.0/pgconn#ParseConfig).

Первый скан выявил advisories в транзитивных модулях `golang.org/x/net` и `golang.org/x/crypto`. Закреплены обновлённые версии `v0.64.0` и `v0.60.0` соответственно. Повторный `govulncheck` для тестового кода с целями Linux и Windows amd64 завершился без находок. [Go advisory для x/net](https://pkg.go.dev/vuln/GO-2026-6866), [Go advisory для x/crypto](https://pkg.go.dev/vuln/GO-2026-6355).

## Воспроизведение

Из `tests/dependencies` на Linux выполните:

```bash
export GOWORK=off CGO_ENABLED=0
go mod verify
go test -mod=readonly ./...
go vet -mod=readonly ./...
python3 -B verify_sbom.py
go run golang.org/x/vuln/cmd/govulncheck@v1.10.0 -test ./...
```

В PowerShell задайте `$env:GOWORK = 'off'` и `$env:CGO_ENABLED = '0'`, используйте `python` для проверки SBOM. CI запускает smoke-тесты и сверяет SBOM на обеих ОС. Первичная загрузка модулей и запрос к Go vulnerability database требуют доступа к сети.

[SBOM CycloneDX](../tests/dependencies/sbom.cdx.json) перечисляет зависимости, которые компилируются в тестовый бинарник на каждой из двух ОС, а также Go standard library и встроенный SQLite. Извлечённые из zip модулей тексты лицензий и уведомления проверены для этого графа. Для релизных бинарников комплект уведомлений формируется по их собственному графу и включает вложенные уведомления SQLite/libc и Go. [Лицензия SQLite](https://sqlite.org/copyright.html), [уведомления modernc/sqlite](https://gitlab.com/cznic/sqlite/-/blob/v1.62.0/LICENSE-3RD-PARTY.md), [уведомления modernc/libc](https://gitlab.com/cznic/libc/-/blob/v1.80.1/LICENSE-3RD-PARTY.md).

Модуль gateway использует тот же SQLite pin через SDK replay и напрямую в controlstate. Controlstate также использует уже закреплённые UUIDv7 (`github.com/google/uuid v1.6.0`, BSD-3-Clause) и Windows owner lock (`golang.org/x/sys v0.50.0`, BSD-3-Clause). Версии и тексты лицензий не менялись; UUID теперь входит и в Windows compiled inventory. Отдельный smoke-модуль проверяет выбор библиотек, включая PostgreSQL. Результаты сквозной проверки обратного HTTP/3 на Linux и Windows приведены в [отчёте QUIC spike](quic-spike.md). Отдельными условиями приёмки остаются транзакции и recovery реальных SQL backend, OS owner lock и проверка production-артефактов.

Startup config validation использует эти три новых compiled modules; существующий `x/text`
остаётся на закреплённом pin. Тексты лицензий добавлены в `docs/third-party`, gateway
SBOM обновлён для Linux/Windows amd64. Go 1.27.5 race/vet и Windows build/test compile
проверяются вместе с gateway; отдельный transport/storage smoke module не импортирует
config и не меняет свой inventory. В текущей сессии `govulncheck v1.10.0 -test
./internal/config ./docs` на Linux не обнаружил уязвимостей; это результат проверки
достижимого кода, не гарантия отсутствия всех ошибок parser/schema libraries.


SDK pin обновлён на опубликованный `10c0f2ede631936e5b2c276d1b94f62f538f45b6`:
codec, durable recipient backend и bounded mTLS Synchronizer входят в module
graph. Integration tests используют настоящий Synchronizer/Run и native gateway
endpoint без ручного преобразования wire response в trusted Update. Проверяются
Full/Delta/heartbeat, policy failure→Full recovery, revoke, epoch/cursor rollback,
clean reopen и явная ротация отозванного grant. При отмене HTTP клиентский cleanup
и серверный blocked policy callback остаются независимыми owners: store/slot
освобождаются только после своего actual cleanup.

Private SQL schema gateway —v6 (explicit offline Upgrade1…5→6); tunnel wire/schema/fixtures не менялись.
Оба test inventories обновлены вместе с SDK checksum, local replace отсутствует.
Остальные dependencies и root SDK license не меняются. Наличие SDK в graph не
включает scheduler/production authority автоматически. Issuer ingress, legacy
bootstrap/import, credential sync и launcher wiring остаются отдельной работой;
эти tests не заменяют signed long-stream acceptance после real replay barrier.

SDK pin `f0ebe0d617db0f264aec865f11328c26fafabbda` сохраняет strict issuer ingestion codecs и фиксирует Windows file identity до первого recipient Full. File fault tests освобождают idle SQL handles, сохраняя live pool/store; fail-closed fence проверяется до SQL reconnect. Оба inventories/checksums обновлены без остальных dependency changes. Explicit POST adapter подключён в service listener.

SDK pin `acead0360e72b691760cddca6a6a04b3c480def9` включает bounded issuer Publisher (`a2cda0c`) и explicit absolute deadline checks после I/O cleanup/decode. Publisher→actual gateway POST→GET/Synchronizer/CheckUser проверяется без local replace; оба module graphs/checksums/SBOM обновлены вместе, остальные версии сохранены.

SDK pin `2e5840a` добавил fixed-HTTPS JWKSLoader, managed issuer и
explicit delivery.Config.Issuer/VerifyContext API из `71d85ca`. Servicecall
использует admission context для проверки, а deployment PlanIssuer/IssuerSources
подключает managed issuer с explicit roots. HMAC/expected binding предшествуют
bounded unknown-kid fetch с общим gate≥30s; полная local HMAC/JWT/header проверка
повторяется после него. Static verifier остаётся без I/O. Source lifecycle
принадлежит composition; production policy/revocation authority и launcher
остаются отдельной работой.

Gateway и dependency-test module используют один published pseudo-version без
local replace; оба compiled inventories и checksums обновлены синхронно,
остальные module versions неизменны. Native signed mTLS integration проверяет
rotation на HTTP1/HTTP2, обе signing legs, replay-before-dispatch и отмену actual
JWKS fetch через HTTP2 admission context. Fixtures используют test policy и
in-memory replay, без production authority/durable signed acceptance.

SDK `2e5840a` также уточняет client cancellation fixture: сервер явно abort-ит
stream вместо гонки normal EOF с отменой. Production код SDK между `71d85ca` и
`2e5840a` идентичен. Root SDK license проверен против скачанного модуля.

SDK `68782ac` добавил strict credential codec (preflight64KiB,
required empty service value), отдельные CredentialSQLite и
CredentialSynchronizer с permanent merge/freshness≤5s, immutable owner filter и
single actual producer. Explicit credential polling≤2s/Timeout≤2s, static source
credential hard deadline и generation fence до fetch проверяются против actual
native gateway GET и durable recipient CheckCredential; source failure требует
Full, old grant отказан, explicit new grant owner восстанавливается через Full.
Оба gateway module graphs/checksums/SBOM обновлены синхронно, остальные versions
сохранены. SDK MIT license unchanged; local replace/go.work не используются.
 Per-call/renewal/registration consumption
и actual5s native termination остаются следующей работой.

Обновление безопасности от 2026-12-11: Go 1.27.5 и x/net v0.64.0 заменяют
уязвимые Go 1.27.4 и x/net v0.63.0. Исправленные версии подтверждены
[Go vulnerability DB (GO-2026-7052)](https://vuln.go.dev/ID/GO-2026-7052.json).
Стандартная библиотека обновлена вместе с компилятором, SBOM и уведомлением
о лицензии. Требования x/net также повышают x/crypto до v0.60.0; прочие версии
сохранены. Wire- и SQL-контракты этим обновлением не меняются.

SDK pin `06f7c54` разделяет отмену потока и сбой общего источника
отзывов, поддерживает продление проверки безопасности текущей сессии. Gateway продолжает использовать существующие
explicit authority callbacks; установка нового pin не добавляет credential
проверки в registration или signed runtime автоматически. Оба module graphs
используют одну опубликованную revision, MIT notice сверён со скачанным модулем.
