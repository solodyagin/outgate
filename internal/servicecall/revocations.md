# Authenticated user revocation endpoint

`Config.Revocations` явно включает только canonical
`GET /outgate/revocations?scope=user` по [нормативному контракту](../../docs/revocations.md).
Nil отключает user scope; при обоих выключенных GET scopes сохраняется reserved404; discovery и suffix/escaped path варианты не попадают
в service dispatch или SPA. Это service-mTLS read API, не issuer ingestion/Admin
API и не signed business request: HMAC/replay/route/Resolve/dispatch не выполняются.

Настройте borrowed `Store`, обязательный `Authorize(ctx, peer, grant)` для текущей
read policy/security health, positive GlobalRate и per-service Callers (≤256),
MaxActive1…1000 и Timeout≤2s (default2s). Rate buckets/map копируются. Без любого
обязательного input NewServer отклоняет конфигурацию. Callback обязан учитывать
context, не выполнять rate/admission side effects, проверять exact peer/grant и
давать future lease≤5s. Результат ограничивается исходным request deadline,
certificate/grant expiry и freshness snapshot. Authorize вызывается до чтения
и повторно после source/encoding; он не заменяет проверку grant или source scope.

Listener независимо проверяет verified TLS1.3 chain/SPIFFE service identity,
certificate lifetime/expiry и exact Host allowlist. Public grant ID берётся из
единственного header; secret/JWT/Cookie/HMAC не нужны и не создают authority.
`GrantForPeer` заново проверяет exact service/instance/SPKI/serial/grant,
credential revocations и generation fence. Recipient выбирается только из TLS
peer.ServiceID, никогда из query или X-Outgate caller/target hints. Source
независимо проверяет configured recipient/issuer scope/config fence и consistent
snapshot. После source/encoding grant и текущая policy проверяются повторно.
Current-policy deny даёт403, unavailable/invalid lease/state даёт503; stale
положительная проверка не заменяет актуальную. Бounded lease не обещает atomic
revocation во время network write: все исходные security deadlines сохраняются.

Query parser ограничен512 bytes, URL-decoding выполняется один раз, allowed keys
только scope/cursor/epoch и ровно по одному. Неполная пара, noncanonical/overflow
uint64, zero/invalid epoch, duplicate/unknown fields отклоняются400. Scope=user
обязателен. GET body запрещён: declared/unknown body/transfer encoding отклоняются,
для native HTTP/2 zero-length Body проверяется одно-byte EOF probe под native
read deadline, без drain upload. POST/прочие методы дают405+Allow:GET.

Admission использует listener-global rate/overall timeout и отдельные endpoint
GlobalRate/per-caller limits и nonblocking active pool до SQL/callbacks. Unknown
caller даёт403, excess429+Retry-After:1. Slot сохраняется до фактического callback,
source и response I/O cleanup; context timeout или native stream reset его не
освобождает. Никаких очередей или replacement workers нет. Native read/write
deadlines ограничивают I/O; HTTP/1 connection закрывается при deadline даже при
late callback, HTTP/2 deadline затрагивает только affected stream. Cooperative
callback contract остаётся обязательным; blocked callback сохраняет owner.

Source возвращает полный bounded domain batch, SDK encoder проверяет wire64KiB
до полного output allocation. Oversized Full/Delta не отправляется частично:
503. Gap —200 без entries/usable freshness по нормативному codec. Success имеет
application/json, no-store, Content-Length и исходный exact recipient/epoch/cursor.
Ошибки не включают исходные identifiers, store errors, query/body или credentials;
no-store сохраняется и при ingress/readiness/rate rejection. Последняя проверка
deadline/freshness предшествует headers; Flush завершается под native write bound
до освобождения slot и сброса deadlines.
Сжатие/redirect/cache/ETag/304 не добавляются.

NewServer включает explicit handler/store ownership guard при Revocations даже
без signed renewal. Сохраняйте Handler/ConnContext, останавливайте через
`ShutdownServer` и дожидайтесь actual handlers перед закрытием borrowed control
store. Plain http.Server.Shutdown после HTTP/2 reset недостаточен. В shared gateway
runtime Store должен оставатьсяnil: runtime копирует endpoint config и привязывает
свой owned ControlStore; foreign/prebound store запрещён. Shared readiness и
реальный replay restart barrier остаются обязательными и для endpoint.

Реализация не создаёт authority из внешнего кеша. Source provisioning/retention/
issuer filtering и operator recovery остаются по [controlstate](../controlstate/README.md).
Upgrade legacy schema оставляет user source disabled; authenticated historical
bootstrap/import/reconfiguration, issuer ingress, publisher health, YAML/launcher
mapping, SDK credential consumer и production Lookup/CheckUser/readiness
wiring остаются отдельной работой. Gateway SDK pin содержит опубликованный
Synchronizer `10c0f2e`; integration tests вызывают настоящий Sync/Run против
native endpoint с persisted recipient SQLite/CheckUser, без ручного Apply DTO.
Проверяются initial/delta/heartbeat, failure→Full recovery, reopen, issuer/session/
key revoke, epoch/cursor rollback и explicit grant rotation. Клиентский cancel/
Shutdown завершает только его actual cleanup; server policy callback может ещё
держать свой slot/borrowed source, и server Shutdown обязан дождаться его отдельно.
Это не production long-stream/platform/load acceptance.

Credential scope включается независимо через `Config.CredentialRevocations`;
см. [credential endpoint](credential-revocations.md). User-only конфигурация
по-прежнему отклоняет credential query400 без user snapshot fallback.
