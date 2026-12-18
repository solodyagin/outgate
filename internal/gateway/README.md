# Общий runtime подписанного service ingress и QUIC

`OpenSQLiteRuntime(Config)` связывает выделенный подписанный HTTPS listener с
`quictunnel.SQLiteRuntime`. QUIC runtime единолично открывает существующие control
и replay SQLite stores; HTTP admission использует те же handles. Повторного
`OpenSQLite` и второго restart barrier нет. Отсутствующее состояние не создаётся.

`Config.Service` задаёт authorities, attribute headers, JWT verifier и response
rewrite. TLS identity, trust domain, registry, replay namespace/store, resolver
и admission callbacks задаёт общий runtime; overrides запрещены. `Config.State`
задаёт accepted HMAC key source, фиксированные caller rate limits и optional
user-security check. `Config.RecipientKeyIDs` задаёт явную map recipient service →
active gateway signing key ID (1…256 entries, только известные registry services,
валидные service/key IDs). Map копируется при startup. После exact transport
resolution runtime получает этот ID через State.Keys для leg=outgategateway,
проверяет returned ID/32…4096 secret bytes/NotAfter и копирует secret. Затем
BindStateAdmission повторно сверяет тот же ID/bytes, durable revocations и lifetime;
после replay commit сохраняются прежние revalidation checks. Caller не выбирает
recipient key ID; неизвестный target, key source error/expiry/смена bytes не
вызывают fallback на другой ключ или transport. Store внедряется владельцем. Конфигурация QUIC валидирует
статический certificate/key; HTTPS использует отдельную копию DER/CA pool с тем же
ключом, TLS 1.3, required verified client certificate и без session tickets.
Private key и внешние sources должны оставаться неизменяемыми либо предоставлять
собственный безопасный rotation API.

Обязательный `KeyHealth` проверяет доступность авторитетного key source и выдаёт
freshness deadline не далее пяти секунд. Он дополняет настоящие control/replay
проверки и optional `Tunnel.AdditionalSecurity`, ограничивая также QUIC security
renewal. Все callbacks обязаны соблюдать context. Проверка не заменяет per-call
accepted-key lookup и post-commit revalidation в `BindStateAdmission`.

После route selection resolver обращается только к `Session(route.Session)`.
Он не ищет новую сессию по instance ID. Durable replay commit, revalidation того
же caller/key/recipient, gateway signing и streaming остаются в существующем
servicecall pipeline. Business retry отсутствует.

`Serve(tcp, udp)` принимает оба sockets на первом валидном вызове. TCP ограничен
существующими global/per-IP pre-TLS quotas, QUIC — собственными admission/memory
reservations. `MaxRequests` ограничивает одновременно выполняющиеся HTTP handlers
и внешние `Ready` probes без очереди; перегрузка HTTP получает 429. `Ready`
проверяет работающий TCP listener и настоящую QUIC/publication/control/replay/key
readiness. Во время 120s replay warmup service ingress получает 503 до входа в
signed pipeline; registration/renewal могут продолжаться по правилам QUIC runtime.

`GracefulShutdown(ctx)` сразу запрещает новые HTTP handlers/probes и QUIC
admission/resolution и снимает readiness. HTTP server прекращает accept, сохраняя
активные requests; QUIC BeginDrain параллельно запускает Reconnect текущих exact
sessions. Общий deadline — minimum caller deadline и 30s; новый budget на каждый
listener/session не создаётся. Пока завершаются handlers/probes и reconnect
handshakes, HTTP base contexts, UDP и QUIC security renewal остаются живыми.
Legacy sessions без negotiated quiescent fence закрываются fail-closed.

После завершения всех участников либо истечения grace deadline остаток
отменяется: HTTP contexts/server, QUIC native connections и transport, затем UDP.
QUIC отправляет close до закрытия UDP. Stores закрываются только после actual
возврата всех HTTP handlers/probes и native QUIC owners/checkers. Истечение caller
context возвращает ошибку, сохраняя ownership; cleanup продолжается фоном.
Повторный GracefulShutdown не продлевает первый maximum budget; более ранняя
отмена caller его прерывает. Budget ограничивает graceful network period, а не
время ожидания callback, нарушающего cancellation contract.

`Shutdown(ctx)` сохраняет прежнюю immediate cancellation семантику и может
прервать уже начатый grace period. Неожиданная ошибка любого Serve также
немедленно прерывает grace. Ожидаемый http.ErrServerClosed после HTTP Shutdown не
считается отказом QUIC sibling; последующая настоящая UDP ошибка возвращается
из Serve. Shutdown/GracefulShutdown нужно дождаться и после ошибки Serve.
Прямой quictunnel.BeginDrain не закрывает shared stores; composing owner обязан
вызвать Stop/Shutdown после своих store users. Rejected Serve сохраняет caller
ownership sockets, включая shutdown до первого Serve.

Deployment launcher, полный browser ingress, полное YAML mapping, authenticated keyring/JWKS/certificate
reload sources, служебный health listener, aggregate process RAM/FD budgets,
Admin mutation publication и настройка revocation endpoints остаются отдельной
работой. TCP/QUIC reservations не доказывают RSS bound.

Lifecycle tests используют private fake owner для управляемых listener failures,
handler/health cancellation и overload. Отдельные real SQLite/UDP/TCP+mTLS tests
проверяют warmup refusal, единое ownership, сохранение обоих stores под blocked
health callback и cleanup неуспешного construction. Успешный signed HTTP→QUIC
streaming и запрет dispatch после replay-time mutation проверяются существующими
servicecall/quictunnel tests; полной acceptance общего production launcher нет.

Graceful lifecycle tests проверяют оба порядка HTTP/QUIC completion без раннего
cancel, общий deadline/default30s, admission denial during grace,
immediate abort, UDP failure после intentional HTTP shutdown и timeout с retained
stores под blocked health callback. Real SQLite/QUIC/pinned SDK driver проверяет
validated reconnect во время replay warmup без его сокращения; blocked registry
cleanup сохраняет native quotas/store ownership и после forced stop. Полный
signed HTTP→QUIC exchange общего runtime после restart barrier и native Windows
runtime acceptance остаются отдельной проверкой.

Регрессия recipient signing-key wiring покрыта прямым тестом того же
bindRecipientAdmission, который вызывается production constructor: реальный
SQLite store принимает selected active key, отклоняет revocation и изменение
bytes между selection и durable recheck. Transport/registry admission в этом
тесте явно synthetic и не выполняет business dispatch. Startup file/env loader
добавлен отдельно в internal/keyring; authenticated reload и полное deployment
YAML mapping остаются следующими шагами.

`internal/keyring.Load` предоставляет bounded startup file/env HMAC source:
State.Keys=ring.Keys, KeyHealth=ring.Health, RecipientKeyIDs=ring.RecipientKeyIDs().
Его NotAfter задаётся явно; loaded configuration остаётся static до restart.
Источник закрывает владелец после actual runtime cleanup. Health проверяет только
локальное состояние keyring; durable revocations остаются в StateAdmission.
См. [границы и формат источника](../keyring/README.md).

`internal/deployment.PlanSharedSecurity` добавляет проверенный startup security
subset для QUIC-only shared identity: SAN, matching server identities/service CA,
Admin/service CA separation и конечные TLS/CA/HMAC deadlines. `sources.Bind(base)`
подключает TLS, State.Keys, caller limits, authorities и KeyHealth; complete YAML
mapping/launcher остаются отдельной работой. Runtime заимствует sources; владелец
закрывает их только после actual runtime cleanup. См. [границы mapping](../deployment/README.md).

`internal/deployment.PlanSQLiteState` дополняет security plan настройками registry,
SQLite control/replay, quotas и replay capacity. Epochs и minimum control revision
задаёт владелец установки; план не открывает/инициализирует stores и не заменяет
persistent rollout старым YAML. См. [границы state mapping](../deployment/state.md).

`Config.Resources` подключает общий admission pool к обоим pre-TLS ingress paths;
`TCPConnectionBytes` задаётся оператором явно. Count/per-IP/charged-byte резерв
QUIC сохраняется до actual worker cleanup, TCP — до возврата underlying Close.
Существующие локальные quotas остаются обязательными. `deployment.BindSharedResources`
маппит соответствующие YAML ceilings в консервативный общий TCP+QUIC pool.
Это не RSS/FD/stream budget; см. [границы reservation](../resourcebudget/README.md).

`deployment.PlanQUICTransport` добавляет local transport/admission/wire limits и
TLS/registration deadlines из YAML + explicit owner reservations. Его pure validator
разделяет проверки с runtime construction. Fixed heartbeat/shutdown/bootstrap-control
настройки принимаются только в поддерживаемом профиле. См. [границы transport mapping](../deployment/transport.md).

`servicecall.ComposeRuntimeHandler` оставляет signed GlobalRate и overall HTTP
budget перед shared readiness/store checks, сохраняя одну token charge на запрос.
Header/body-idle deadlines применяются в signed dispatch; более короткие security
leases по-прежнему ограничивают exchange. См. [границы HTTP policy](../servicecall/http-policy.md).

`Config.Service.Requests` может подключить общий total/per-target pool для signed
exchanges. `deployment.BindRequestResources` связывает required YAML target limit
с explicit MaxRequests transport reservation. Pool не снимает прежний runtime cap
перед readiness и удерживает отдельный slot до actual body cleanup, даже если handler
уже вернулся. См. [границы request budget](../servicecall/request-budgets.md).

`Service.Renewal` явно резервирует bounded pool для renewable signed exchanges.
Runtime сам связывает exact durable grant/key/policy/user rechecks с актуальными
replay/KeyHealth/additional-security dependencies, без reselect/nonce/retry.
Renewal не продлевает certificate/JWT/recipient/HTTP hard deadlines; native expiry
не ждёт зависший callback, а runtime удерживает stores до его завершения.
Это gateway-side boundary; independent SDK incoming lease пока остаётся ≤5s.
См. [security renewal и ограничения](../servicecall/security-renewal.md).


Explicit `Service.Revocations` использует тот же owned ControlStore: передавайте
Store=nil, runtime привязывает свой pointer без изменения caller configuration.
Попытка подставить prebound/foreign store отклоняется. Rate/MaxActive/read-policy
callback и timeout задаются явно по [endpoint contract](../servicecall/revocations.md).
Shared readiness/MaxRequests/connection budgets и handler/store shutdown guard
сохраняются; endpoint не обходит replay recovery barrier общего runtime.

When an explicit issuer publication authority is installed, its HealthAll joins
KeyHealth and prior AdditionalSecurity using the earliest valid lease. The same
authority must guard filtered user-revocation GET freshness when POST is enabled.
See [issuer authority](../controlstate/issuer-authority.md); the runtime does not
invent upstream issuer metadata or persistence.

`Service.CredentialRevocations` независимо включает credential GET и также
принимает только nil Store: runtime копирует config и привязывает owned
ControlStore, сохраняя handler shutdown guard. Quotas/read-policy lease задаются
явно; source должен быть заранее provisioned в schema6. См.
[credential endpoint](../servicecall/credential-revocations.md). Это не включает
SDK credential synchronization или native5s active-session propagation.
## Публикация допуска к исходящему HTTPS

`Config.OutgoingPublications` включает обновление файлов допуска для конкретных
развёртываний раз в секунду. Для каждого потока публикации укажите `Caller`,
`Instance`, нормализованный `Origin` HTTPS-слушателя из `AllowedAuthorities`,
`GatewayOwner` и ID принимаемого HMAC-ключа `SigningKeyID`. Runtime берёт grant,
поколение, идентификаторы сертификата и политику из одной транзакции control
state, а роль — из реестра живых готовых транспортов. Перед установкой
контрольной записи он проверяет, что ревизия, регистрация, роль и ключ всё ещё
актуальны. В снимок попадают только публичные идентификаторы и разрешения.

Для нового потока публикации создайте выделенный каталог снимков `Directory`
и отдельный каталог для `Checkpoint`. Предоставьте 32-байтную `Epoch` из
доверенного состояния и вызовите `InitializeOutgoingCheckpoint` один раз.
Используйте абсолютные пути к локальной файловой системе, поддерживающей
эксклюзивную блокировку и атомарную замену файла. При восстановлении каталога
снимков сохраните действующую контрольную запись. Передайте те же пути и
epoch в `config.NewOutgoingAuthority` шаблона.

На Linux provisioner настраивает выделенную группу читателя, владельца gateway
и наследование группы через setgid на обоих каталогах. Publisher пишет файлы
с режимом `0640`. На Windows задайте наследуемые ACL каталогов. Сервису нужны
чтение и проход к своим файлам. Права записи в каталоги и контрольную запись
принадлежат только gateway. Сохраняйте `.lock` рядом с контрольной записью.
Для каждого развёртывания выделяйте собственный каталог снимков и checkpoint.
Для разных публикаций, control SQLite и replay SQLite используйте разные epochs.
Перед открытием SQLite runtime проверяет настройку каждой публикации, существующую
контрольную запись и соответствующий ключ. На Linux каталоги снимков и checkpoint
с правом записи для группы или остальных пользователей отклоняются.

Runtime начинает выдачу после готовности обоих слушателей и завершения штатной
выдержки replay. При отказе наблюдения контрольная запись не продвигается,
и действовавший снимок истекает в исходный срок до 5 секунд. `PublishOutgoingAuthority`
также доступен для разовой проверки. Shutdown останавливает периодические
публикации и ждёт их завершения перед закрытием хранилищ.

Правила `internal_only` экспортируются как запреты с приоритетом над разрешениями.
Для каждой разрешённой пары caller → target издатель включает одно отдельное
правило HTTPS discovery. Правила подписанных вызовов сохраняют ограничения по
пути, методу и пользовательскому контексту. Локальные файлы
допуска и права доступа задаются явно при развёртывании.
