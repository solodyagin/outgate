# Filtered credential revocations HTTPS v1

Нормативный credential-профиль `GET /outgate/revocations?scope=credential` на
service mTLS listener дополняет ТЗ §5.5.1/§5.5.4 и protocol §9.7. Это отдельный
HTTPS document, не tunnel message; minor/ALPN и существующий scope=user не меняются.
Наличие schema/codec не включает endpoint, scheduler или current authority.

## Request и scope

URL/CA/authority задаются trusted deployment; TLS≥1.3, hostname/CA verification,
service mTLS и текущие certificate/grant/policy checks обязательны. Redirect,
proxy routing из ответа, system-root fallback, cache/304 и автоматическое
переключение на user-профиль запрещены. Пользовательский JWT/HMAC/Cookie не
заменяет authentication этого endpoint. GET body запрещён.

Допустимы только query keys scope/cursor/epoch, каждый ровно один раз;
unknown/duplicate keys и неполная пара cursor/epoch дают400. Scope ровно
`credential`. Без cursor/epoch запрашивается Full. Delta содержит последний
**durably committed** cursor и independently provisioned nonzero32-byte epoch
(canonical uint64 decimal /64 lowercase hex). Epoch из ответа не меняет trusted
installation epoch. Новый профиль включается явно; user-only endpoint обязан
отказать неподдерживаемому scope, а не вернуть user snapshot как credential allow.

Внешний service_id — exact recipient, выведенный из authenticated identity,
не query/header selection. Источник применяет trusted recipient filter: собственные
credentials, разрешённые peers/callers и signing authorities, необходимые для
проверяемых incoming/outgoing/tunnel legs. Глобальный список чужих credentials
не выдаётся. Каждая entry содержит service_id **владельца отзыва**, который может
отличаться от recipient. Consumers проверяют свой provisioned recipient/scope;
наличие entry не даёт прав на service или возможность выбирать другой источник.

Snapshot, filter, cursor и watermark читаются атомарно. Cursor принадлежит exact
recipient/credential scope, независимо от user cursor/control revision. Пропущенные
чужие события не означают gap. Filter change атомарно повышает continuity floor:
запрос delta с base_cursor до этого floor получает gap, затем нужен Full на новом
boundary до использования изменённых прав. Нельзя публиковать новую разрешающую
policy поверх неполного credential filter. Cache не является policy snapshot.

## Response и encoding

200: application/json, Cache-Control:no-store, без compression, ETag/304, partial
206 и pagination. Body≤65536 bytes, entries≤4096, JSON depth≤32. Ограничения
действуют на decoder и encoder до выделения complete serialized body. Unknown/
duplicate keys на любой глубине, null, trailing JSON, invalid UTF-8/unpaired
surrogates запрещены. Field names exact-case; escape alias не обходит duplicate
checks. Все uint64/time поля — canonical decimal JSON strings без escapes,
leading zeros/знака/exponent; numbers запрещены. Uint64≤18446744073709551615.
Time — whole Unix seconds1…9223372036, не milliseconds/local time.

| Поле | Значение |
|---|---|
| service_id | Exact recipient service ASCII ID≤64 bytes |
| scope | Только credential |
| epoch | Independently provisioned nonzero32-byte fence, 64 lowercase hex |
| full / gap | Обязательные JSON booleans |
| base_cursor / cursor | Atomic scope boundary; base исходный, cursor новый |
| observed_at | Watermark полного authoritative observation, не время сериализации кеша |
| valid_until | Для usable ответа observed_at < valid_until ≤ observed_at+5s |
| entries | Complete bounded array, empty array допустим, null запрещён |

Entry имеет ровно kind/service_id/value. Service ID владельца соответствует
`[A-Za-z0-9][A-Za-z0-9._-]{0,63}`. Duplicate `(kind,service_id,value)` запрещены.

| kind | value |
|---|---|
| service | Обязательная пустая строка; отзывает все credentials этого service |
| spki_sha256 | Ровно64 lowercase hex SHA256 DER SubjectPublicKeyInfo |
| certificate_serial | Canonical lowercase hex положительного serial, без знака/leading zero, ≤256 bytes; `SerialNumber.Text(16)` |
| grant_id | Canonical unpadded base64url,22…128 bytes, decoded length≥16; только public ID, не grant secret |
| hmac_key_id | Exact `[A-Za-z0-9][A-Za-z0-9._-]{0,127}`, без изменения регистра |

Kinds соответствуют durable control-state credential targets. Исторический
непредставимый serial/identifier нельзя молча нормализовать или исключить из
полного snapshot: source отказывает до явного trusted repair. Этот профиль не
расширяет границы service IDs или credential target API.

Отзыв credentials **постоянен в пределах installation epoch**: entry не содержит
expires_at и не удаляется из-за TTL snapshot, omission Full, смены filter или
истечения certificate/grant. Service/HMAC ID не переиспользуются для обхода отзыва.
Контролируемая смена epoch/recovery требует independently authorized state и
сохранения всех ещё значимых отзывов; empty reset не является recovery.

- Full: full=true, gap=false, base_cursor="0"; все relevant permanent revocations
  на cursor. Cursor может0. Receiver атомарно merge-ит entries с известными
  tombstones, не откатывает committed cursor/observed_at и не un-revoke-ит omission.
- Delta: full=false, gap=false, base_cursor равен requested/committed cursor;
  cursor≥base_cursor. Все relevant события интервала `(base_cursor,cursor]`.
  При равном cursor разрешён только пустой heartbeat. Удалений/un-revoke нет.
- Gap: full=false, gap=true, entries=[], valid_until=observed_at; base_cursor
  равен requested, cursor — source boundary без утверждения monotonicity.
  Никакой lease не продлевается; нужен Full. Epoch mismatch требует operator
  recovery, а не автоматического переноса на новую epoch.

Если complete Full/Delta не помещается в batch/byte bound, источник возвращает503;
truncation, eviction tombstones и paged positive publication запрещены. Capacity
exhaustion остаётся fail closed до trusted maintenance; профиль не обещает
бесконечного роста хранилища или автоматического восстановления.

400 malformed; 401 authentication (TLS может завершиться до HTTP);403 denied
identity/grant/scope;405 иной метод (Allow:GET);429 quota (Retry-After:1);503
unavailable/stale/incomplete/oversized source. Errors no-store, без credential
IDs/секретов/raw snapshot. Ни один non-200, включая304, не продлевает freshness.

## Consumer и сроки

Codec проверяет только bounded document, не TLS/auth/completeness/local freshness.
Fetcher до atomic durable Apply проверяет configured authority, exact recipient/
scope/epoch, Full/Delta request binding, continuity и observed_at≤local now<valid_until.
На каждом Open/restart нужен свежий Full; clock rollback/unknown durability,
malformed/gap/fetch/store failure закрывают credential authority, не сохраняют
старый положительный allow. Existing tombstones не теряются при ошибке.

Credential sync запускается не реже2s; request timeout≤2s и ≤poll interval, один
actual owner без replacement/overlap/catch-up queue. Любой разрешающий lease
ограничен original authoritative valid_until, context, certificate/grant/key и
независимыми runtime bounds. TTL не отсчитывается заново от получения/публикации;
получение старого snapshot не продлевает доступ. Новые вызовы/регистрации и активные
затронутые tunnel/HTTP/WS/SSE прекращаются≤5s после отзыва, отдельно от user budget30s.
Native expiry должен срабатывать даже при зависшем fetch/callback/cleanup; timeout
не освобождает живой owner и не разрешает replacement fetch/business retry.

Revocations не подтверждают policy, grant validity, trusted epoch/revision floor,
signing-key health, JWT или replay readiness. Пригодный пустой snapshot означает
только отсутствие известных relevant отзывов. Durable gateway source/filtered GET,
SDK credential store/HTTPS synchronizer и per-call/renewal/registration wiring
проверяются отдельно. Этим контрактом production CLI не открывается.
