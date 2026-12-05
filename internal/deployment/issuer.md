# Managed interservice issuer mapping

`PlanIssuer(document, jwksCAFile)` проецирует существующий production
`interservice.identity` из immutable validated config.Document. Plan не выполняет
I/O. `jwksCAFile` — явный trusted startup argument: текущая YAML schema не содержит
отдельного поля JWKS CA. Service/Admin CA и system roots вместо него не выбираются.
Путь и его parent directories защищает deployment; ACL/reload не реализованы.

Поддерживаемый profile: exact issuer/JWKS URL, singleton RS256, фиксированный
outgate-delegation+jwt, max lifetime300s, skew≤30s(default30s), cache TTL>30s…5min
(default5min), unknown-kid refresh interval ровно30s. Более строгий lifetime или
другой refresh budget не игнорируются, а возвращают ErrProfile, поскольку SDK
пока не предоставляет соответствующие configurable ограничения. Периодический
interval1min, при TTL≤1min —30s. Claim map user_id/roles/session_id обязателен;
additional logical claims должны точно соответствовать trusted_attributes.

`plan.Load(ctx)` читает explicit CA через tlsfiles.LoadRoots, затем создаёт
настоящий pinned SDK delegation.Issuer без HTTP fetch/worker. Loaded CA expiry
сохраняется как дополнительный hard bound источника. SDK проверяет остальную
совместимость issuer/claims/URL; ошибки не раскрывают references/material.

`IssuerSources.Bind(base)` устанавливает base.Service.ManagedIssuer и составной
Tunnel.AdditionalSecurity. Existing static/managed issuer override и несовпадающий attribute
mapping отклоняются. Остальная config не меняется: KeyHealth, grant/policy/user
revocations, signing keys, stores, budgets и транспорт остаются независимыми.
Пригодность issuer keys проверяется до/после прежнего AdditionalSecurity callback;
его invalid/overlong lease не превращается в allow через min/capping. Итоговый
health gate≤5s, capped snapshot/CA expiry. Ключи из cache не дают policy authority.

Composition вызывает source.Refresh перед стартом либо source.Run, который делает
initial fetch и периодическое обновление. Bind до загрузки допустим, но runtime
остаётся unready. Один source разделяется между listener/runtime users, без
дополнительных loader на каждый request. Servicecall заимствует managed source
для VerifyContext; отдельно полученный source.Verifier() остаётся local-only.

Source владеет SDK refresh loop; Run/Shutdown делегируют его bounded ownership.
Сначала остановите и join-ите gateway users, затем Shutdown и join Run источника.
Shutdown закрывает borrowed verifier; timeout не означает actual I/O cleanup.
Наличие mapping не создаёт gateway executable и не разрешает пропустить остальные
части production YAML. Настоящие policy/revocation/epoch authorities остаются нужны.

Тесты используют real HTTPS JWKS/PEM и signed RSA assertion, проверяют detached
config, initial unready, shared managed verifier, refusal overrides/header drift,
prior health preservation и shutdown fence. Это component integration с explicit
test evidence, без production issuer deployment или signed reverse HTTP3 acceptance.

Managed binding явно включает SDK delivery VerifyContext в servicecall: после
transport/grant/HMAC/expected binding используется shared bounded unknown-kid
refresh. Admission context≤5s ограничен parent/certificate deadline; после issuer
I/O SDK повторяет local HMAC/JWT/header проверку с текущим временем. Обычный
Service.Issuer остаётся static local-only; совместное задание двух sources
отклоняется. Source lifecycle не передаётся handler, автоматического bootstrap
initial/expired cache и business retry нет.
