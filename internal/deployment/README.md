# Shared ingress security mapping

`PlanSharedSecurity(document, notAfter, tunnelNames)` maps the security subset of
an immutable `config.Document` into a detached typed plan. It performs no IO and
requires production mode, QUIC enabled, WSS disabled, explicit future lifetime,
1–64 explicit tunnel DNS/IP identities, 1–256 signed HTTPS authorities and caller
rate/burst compatible with the existing shared runtime (1–1000000). An omitted
QUIC enabled flag retains the schema default; omitted caller rate/burst become
100/200 as specified by the schema. Tunnel identities are supplied by
the deployment owner because bind addresses do not specify client-verified names.
Service DNS/IP identities come from `interservice.allowed_authorities`; authority
ports are validated without DNS resolution. Authorities themselves remain exact.

`plan.Load(ctx)` loads two server pairs and three CA bundles through `tlsfiles`
and then resolves HMAC references through `keyring`:

- `tunnel.tls` and `interservice.tls` must contain the same ordered DER chain.
  Each private key independently matches its leaf. Different reference paths are
  allowed when their loaded identities match; no fallback selects one identity.
- The certificate must match every explicit tunnel name and every configured
  service authority hostname/IP via SAN verification. This does not establish
  that remote clients trust its issuer, or validate the public/browser or Admin
  server certificate. No implicit system roots, network PKI or DNS lookups apply.
- `auth.service_ca_file` and `interservice.tls.client_ca_file` must produce equal
  explicit trust pools, as required by the current shared identity implementation.
  Other otherwise valid TLS profiles return `ErrProfile`, not weaker defaults.
- `admin.tls.client_ca_file` must be separate from the service trust set. Reused
  SPKI (including reissued certificates) and cross-signing trust paths provided
  in either loaded bundle are rejected in both directions. Hidden external PKI
  paths cannot be discovered by this offline check. This does not prove complete
  credential independence across the deployment.
- The accepted source lifetime is the minimum of the supplied HMAC lifetime and
  all loaded server-chain/CA expirations, including Admin CA. Key lookup lifetimes
  and source health respect this minimum. No watches or automatic reload exist.

The existing file limits remain in force: two certificate files ≤1 MiB each,
two private-key files ≤16 KiB each, three CA files ≤1 MiB each, followed by the
bounded HMAC loader. This is a source-size bound, not a process RAM/FD budget or
an adversarial filesystem sandbox. Inputs must be deployment-controlled local
files with operator-managed ACLs. File IO and X.509 operations are synchronous;
context checks do not guarantee interruption of arbitrary blocked filesystem IO.

`SharedSources.Bind(base)` fills only shared security fields in a caller-composed
`gateway.Config`: TLS identity/roots/trust domain, exact HTTPS authorities and
trusted attribute headers, per-caller rates, State.Keys, active recipient IDs and
KeyHealth. Existing overrides of those fields are rejected. DER, private keys,
CA pools, maps and slices are detached for each binding. Other runtime callbacks,
including additional security and user/JWT checks, retain their existing contract.
The shared runtime combines KeyHealth with real control/replay/security readiness;
this source cannot replace durable revocation, replay or exact session admission.

`Health` asserts open/local snapshot validity for at most five seconds. File/env
changes after loading do not change the authoritative startup snapshot. `Close`
immediately denies subsequent callbacks and clears owned HMAC buffers; parsed
private keys and copies returned to runtime consumers are not guaranteed wiped.
Close only after successful runtime shutdown and actual user cleanup, including
cleanup that continues after a shutdown context expires. The runtime borrows these
sources and does not close them. Methods and errors redact source references and
material; context cancellation remains identifiable.

This security projection is not a launcher or a complete typed deployment configuration.
It does not map/serve the public or Admin listeners, storage/initial control state,
full routing/limits, JWT/JWKS, upstream/audit, aggregate budgets, complete credential
independence, signals or maintenance commands. Calling Bind must not be treated as
permission to ignore those YAML sections. Full launch-profile rejection and the
remaining typed mapping are still required before an executable can start traffic.

Tests cover real YAML/file/env loading, SAN errors, identity/pool incompatibility,
CA SPKI reuse and cross-signing, earliest deadlines/expiry, no overrides, detached
bindings, source replacement/removal, concurrent close and redacted errors. A real
SQLite shared-runtime constructor test provisions stores explicitly in its harness,
binds loaded sources, preserves unstarted/warmup refusal and shuts down before
closing borrowed sources. Remaining admission/transport settings in that test are composed by
the harness; state settings are mapped by `PlanSQLiteState` from the same YAML. No full YAML launcher, signed dispatch after the 120s recovery barrier
or native Windows runtime acceptance is claimed.

The [SQLite state/registry component plan](state.md) adds typed mapping for paths,
rollout, active-passive pools, quotas and replay capacity with independently supplied
epochs/revision floor. It composes with the security plan; full launch mapping and
aggregate transport/process budgets remain unfinished.

`BindSharedResources(document, base, tcpConnectionBytes)` installs an optional
shared admission pool from the configured connection/per-IP/global-buffer ceilings.
It explicitly charges TCP and QUIC together, preserves local quotas, and requires
an operator-provided TCP connection charge. See [reservation scope and ownership](../resourcebudget/README.md).
Transport/admission policy, handler/stream/FD/CPU budgets and full launch-profile
mapping remain unfinished; a charged-byte pool is not a process RSS bound.

The [QUIC transport/admission plan](transport.md) maps local reservations, registration
rates, native buffer/wire limits and TLS/registration deadlines, using runtime-shared
IO-free validation. Fixed unsupported tuning is rejected. The constructor harness
now combines all four projections from one YAML document with explicit installation
evidence and measured reservations; complete launch mapping remains unfinished.

`BindHTTPPolicy` maps signed ingress rate/burst and routing HTTP header/body-idle/
overall deadlines and independent streaming request/response byte limits. The gate
remains outside shared readiness and the deadlines cannot extend existing security
leases. See [HTTP policy behavior](../servicecall/http-policy.md).
`BindRequestResources` maps the required target concurrency and explicit transport
`MaxRequests` reservation into an owned-request pool, retained through handler and
body cleanup. It runs after transport binding; see [request budget semantics](../servicecall/request-budgets.md).
`BindStreamResources` maps `streams`/`streams_per_session` (schema defaults 1000/10)
into one signed SSE pool, after response classification and through actual cleanup.
See [SSE budget scope](../servicecall/stream-budgets.md). WebSocket, browser-session,
renewable stream authorization, FD limits and full launch-profile inventory remain deferred.

[Managed issuer mapping](issuer.md) отдельно проецирует interservice.identity
с explicit JWKS CA startup input и owned SDK Run/Shutdown; полный launcher
и остальные authority остаются отдельной работой.

[Issuer metadata handoff](issuer-metadata.md) подключает защищённые локальные
наблюдения и durable SQLite checkpoint к POST отзывов и filtered user GET.
Источник открывается и передаётся в gateway runtime отдельным typed bootstrap.

## План служебных слушателей

`PlanSharedIngress` собирает из одного production YAML планы TLS/HMAC, SQLite,
QUIC и лимиты служебного HTTPS. Установочные параметры передаются явно через
`SharedIngressInputs`, включая epochs хранилищ, минимальную подтверждённую
ревизию control state, идентичности TLS, ресурсные резервы и файлы публикаций.

`Open` загружает защищённые ключи и открывает provisioned runtime. Gateway
проверяет доступность ключа публикации, контрольную запись и различие epoch
публикации от epochs хранилищ и других публикаций до открытия SQLite.
Инициализация новой контрольной записи выполняется отдельной операцией установки.
`Addresses` возвращает адреса двух слушателей для вызывающего компонента.
После успешного открытия сначала остановите runtime и дождитесь завершения
обработчиков, затем закройте `SharedSources`.

План предназначен для композиции служебных слушателей. Полный запуск gateway
требует подключения публичного и административного ingress, обязательных
провайдеров, проверки покрытия launch-конфигурации и управления процессом.

`SharedIngressPlan.RunIngress(ctx, base)` добавляет владение lifecycle публичного
HTTPS, служебного HTTPS и QUIC. Метод открывает только существующие provisioned
stores и привязывает все три сокета до старта serving. Отмена context или отказ
любого listener останавливают композицию. Сначала завершаются публичные handlers,
затем общий runtime; loaded key sources закрываются после actual cleanup.
Общий graceful budget составляет 30 секунд. Зависший callback может задержать
возврат: истечение бюджета не освобождает используемые им stores и sources.

Это component API, а не production launcher. Вызывающая композиция по-прежнему
отвечает за provisioning, authorities в `base`, отдельные management listeners
и проверку полного профиля через `CheckProductionLaunch` перед открытием ресурсов.
Метод не заменяет эту проверку, не создаёт CLI и не открывает готовность до штатного replay recovery. Проверены отмена,
отказ listener, порядок завершения handlers и реальный SQLite/HTTPS/UDP lifecycle
с отказом публичного запроса во время recovery; успешный сквозной ответ сервиса для отдельного explicit profile проверяется
[public HTTP milestone](../../docs/public-http-milestone.md).

## Проверка полного профиля запуска

`CheckProductionLaunch` принимает документ после `config.Parse` и проверяет
покрытие настроек до загрузки ключей, открытия SQLite и привязки сокетов.
`LaunchCoverageError.Fields` содержит отсортированные пути полей схемы.
В путях `*` обозначает ключ словаря, а `[]` обозначает элемент массива.
Значения, имена сервисов и ссылки на секреты остаются в документе.
Новые поля требуют явной записи в инвентаре после подключения потребителя.

| Область | Настройки, для которых ещё нужна привязка запуска |
| --- | --- |
| Публичный ingress | Минимальная скорость загрузки, trusted proxies, HTTP/IP quotas, WebSocket и включение Service Worker |
| Управление и процесс | `admin`, `audit`, `observability`, `deployment.startup_grace` |
| Выдача credentials | `services.*.grant_permissions`, пределы lifetime сертификата и grant |
| Вызовы и сессии | Начальные `policies` и `internal_only`, provider для issuer и отзывов сессий, настраиваемые пределы контекста, подписи и hop limit |
| Transport и storage | WSS, настраиваемые WebSocket limits и backend за пределами SQLite |

В полном production профиле обязательны startup grace и внешняя очередь аудита.
Проверка сообщает о них и при отсутствии явных полей. Допустимые значения для
уже подключённых компонентов проверяют их собственные планы и конструкторы.
Вызов `PlanSharedIngress` по-прежнему предназначен для запуска служебной части
в составе отдельной композиции. Полный launcher должен пройти
`CheckProductionLaunch` перед открытием компонентов.

## Публичный HTTPS и SPA

`OpenPublicFrontend` загружает публичный сертификат, проверяет SAN для
`server.allowed_authorities` и открывает CA snapshot для настроенного
`upstream.url`. Компонент принимает HTTPS origin без прикладного пути или
query. Слушатель и его остановка принадлежат вызывающему компоненту.
Перед остановкой shared runtime дождитесь завершения публичного сервера.

Сервер использует готовность и реестр shared runtime. Только решение
`Upstream` приводит к обращению к SPA. Неизвестные API-пути получают 404. Выбранные preserve-маршруты и корневой
frontend направляются в точную живую QUIC-сессию после проверки durable
`internal_only` и актуальности route decision. Публичный HEAD также закрыт для
internal-only GET, поскольку приложение может обрабатывать HEAD через GET.
Выбранный недоступный маршрут и не-корневой strip получают 503.
Зарезервированные management paths доступны через свои слушатели.
К SPA передаются исходный escaped path/query, заголовки приложения и заново
сформированные forwarded headers. Ответы и redirects upstream передаются
клиенту с ограничением размера и времени ожидания. Каждая отправка использует
новое соединение HTTP/1.1 с проверкой заданного CA, поэтому этот компонент
пока не использует повторное применение origin-соединений.

В браузерном ответе применяются CSP, HSTS и nosniff. API возвращает inline
только разрешённые MIME-типы, включая JSON по умолчанию. Прочие типы
передаются как attachment. Cookie туннельного сервиса проходит проверку
владельца и допустимых Path/Domain, затем получает Secure, HttpOnly и
настроенный SameSite. Для изменяющего cookie-запроса требуется точный
разрешённый Origin. Приложение проверяет свои CSRF-токены и права пользователя.
Фиксированный SPA upstream по-прежнему обслуживает контент, а Set-Cookie
из него фильтруется. CORS закрыт.

Публичная доставка рассчитана на обычный обработчик SDK. Поддержка внешних
вызовов в том же SDK handler, который проверяет подписанные вызовы, и
внешний strip требуют отдельного SDK binding. SSE и WebSocket в публичном
туннеле требуют сессионного контроля. Включение Service Worker, trusted proxies,
публичные квоты и минимальная скорость загрузки остаются в проверке полного профиля.
