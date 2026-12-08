# Authenticated credential revocation endpoint

`Config.CredentialRevocations` независимо включает canonical
`GET /outgate/revocations?scope=credential` по [нормативному контракту](../../docs/credential-revocations.md).
`Config.Revocations` продолжает управлять только user scope. Disabled scope
даёт400, если другой GET scope включён; при обоих nil путь остаётся reserved404.
Наличие provisioned source само по себе endpoint не включает.

Задайте borrowed Store с enabled schema6 CredentialRevocationConfig, текущий
Authorize(ctx, peer, grant), GlobalRate/per-service Callers, MaxActive и Timeout.
Конструктор, detached buckets, timeout≤2s, native deadlines, body/header/query
bounds, current mTLS/grant checks, два Authorize с lease≤5s, owner retention и
ShutdownServer имеют те же [правила](revocations.md), что user endpoint. У scopes
отдельные callbacks, rate buckets и active slots; listener quotas остаются общими.
Credential профиль не использует user PublicationHealth: durable source проверяет
свои config/hash/clock/floor/access-coverage fences при каждом coherent snapshot.
Authorize всё равно обязан подтвердить текущую read policy и security health;
пустой credential snapshot не создаёт permissions или signing authority.

Exact recipient берётся только из verified TLS identity; public grant должен
соответствовать service/instance/SPKI и оставаться действующим. Grant, service,
SPKI и certificate serial revocations проверяются до и после source/encoding.
Запрос не выбирает владельца credential или другого recipient через headers/query.
Store применяет provisioned owner filter и dedicated credential cursor независимо
от user/control revisions. Entry service_id — владелец, а response service_id —
recipient; чужие события могут сдвинуть opaque cursor без выдачи entries.

Adapter использует только SDK protocol/v1 CredentialRevocationsResponse/Entry и
EncodeCredentialRevocationsResponse из published pin. Service tombstone всегда
содержит required value=""; permanent entries не имеют expires_at. Full/Delta
полные, без pagination/truncation. Source batch overflow или codec preflight
64KiB overflow даёт503 без partial snapshot. Gap переводит zero storage lease в
valid_until=observed_at, full=false, entries=[]; authority не продлевается.
Original snapshot lease, первая и повторная policy lease, request deadline,
certificate/grant expiry ограничивают отправку; late callback не оживляет expiry.

Shared gateway runtime запрещает foreign/prebound Store и привязывает свой owned
ControlStore к detached config. Source provisioning, legacy disabled source
bootstrap и filter-update не выводятся из HTTP запроса. CLI production/development
этим endpoint не открываются. Pinned SDK CredentialSQLite/CredentialSynchronizer проверяются против actual
GET с двумя durable DB: Full/Delta/heartbeat, owner filter, permanent retention,
policy failure→Full recovery, reopen, revoked grant и explicit grant rotation.
Per-call/renewal/registration consumption и actual5s native propagation остаются
отдельной работой; fetch/store integration не заявляет такую приёмку.
