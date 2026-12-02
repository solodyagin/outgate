# Issuer user-revocation ingestion HTTPS v1

Нормативный `POST /outgate/session-revocations` на service mTLS listener дополняет
ТЗ §5.5.4/§5.5.6 и [filtered GET](revocations.md). Это одна bounded security command,
не business dispatch, Admin API, browser route или tunnel control message.
Wire minor/ALPN не меняются. Schema/fixtures/codec сами не включают HTTP adapter;
до его реализации namespace остаётся reserved404 без service/SPA fallback.

## Identity и полномочия

Fixed HTTPS URL, server CA/hostname и service mTLS TLS≥1.3 задаются trusted
configuration. Redirect/proxy routing из ответа, Cookie/browser JWT, outgatecall
HMAC и raw deployment grant secret не предоставляют права publisher. Требуется
единственный public `X-Outgate-Deployment-Grant-ID` с текущей certificate service/
instance/SPKI binding. Actor — verified SPIFFE `service_id`, не request body,
issuer URL, query или caller/target header. Rotation instance/certificate/grant
не меняет stable service actor, но каждый retry проходит новую credential проверку.

Publisher должен иметь explicit current scope для exact issuer. Для sid/jti
требуется session-revoke permission; issuer_key дополнительно требует права
отзыва signing key этого issuer. Scope на один issuer не позволяет менять другой.
Issuer сравнивается byte-for-byte; source Principals/Recipients и их persisted
configuration fence обязательны. Для jti issuer должен быть принят exact target
service. Service grant или знание sid/jti без publisher scope недостаточны.

Сервер проверяет current peer/grant/service/SPKI/serial/expiry/revocations/generation
и issuer/kind scope **до committed-key lookup**, включая retries. Durable grant/
issuer/source fences повторно проверяются в mutation transaction; cached allow
не даёт право commit после revoke. Внешняя policy/health authority имеет bounded
future lease≤5s, ограниченный request/certificate/grant deadlines и проверяемый
при commit. Зависимость недоступна/просрочена — fail closed. Новый HTTP adapter
обязан расширить trusted storage mutation текущей transactional authorization;
существующий RevokeUser сам не аутентифицирует сеть или publisher credentials.

## Request

Только canonical path, без query и escaped/suffix вариантов. POST body с exact
Content-Type:application/json, без compression, ≤8192 bytes и JSON depth≤32;
Content-Length не отменяет bounded read для chunked/unknown length. Header section
≤32KiB/100 fields, URI≤8KiB. Unknown/null/duplicate поля (включая escaped duplicate
keys), invalid UTF-8/unpaired surrogates, trailing JSON запрещены. Порядок полей
не значим. Все uint64/time поля — canonical decimal JSON strings без escapes,
leading zeros, знака/exponent и overflow, не JSON numbers.

Обязательный единственный `Idempotency-Key` — lowercase canonical UUIDv7 с RFC4122
variant; timestamp≤now+30s и age≤30days, проверяется **до dedup на каждом retry**.
Malformed/duplicate/missing key или future timestamp>30s —400; key старше30days —
409 operation_expired, не новая операция. Codec проверяет только syntax key;
clock window проверяет adapter по текущему trusted времени. Actor/operation
body fields и альтернативные override headers не входят в этот API: adapter не
может выводить actor/operation из них. CAS обязателен в body; If-Match допускается
только как совпадающее assertion, не override. Если If-Match
присутствует, он должен быть единственным strong quoted canonical decimal и точно
совпадать с expected_revision, иначе400; X-Outgate-Change-Reason при наличии также
должен быть единственным и byte-for-byte совпадать с reason.

Request имеет ровно следующие поля по [schema](session-revocations.schema.json):

| Поле | Контракт |
|---|---|
| epoch | Independently provisioned nonzero32-byte fence, 64 lowercase hex; не переустанавливается из запроса |
| expected_revision | Positive uint64 текущей global control revision, ≤18446744073709551615 |
| reason | Непустая строка≤512 UTF-8 bytes, без C0/C1 controls; без claims/secrets/идентификаторов пользователей |
| kind | sid, jti или issuer_key |
| issuer | Exact configured issuer, непустой, ≤2048 UTF-8 bytes, без C0/C1 |
| value | Opaque sid/jti/key ID, непустой, ≤256 UTF-8 bytes, без C0/C1 |
| recipient_service | Для jti — exact assertion aud service ID≤64 ASCII bytes; для sid/issuer_key строго пустая строка |
| expires_at | Whole Unix seconds1…9223372036, canonical decimal string |

Sid/key действуют issuer-wide; jti относится к указанной audience и не может быть
rebound на другой recipient при том же issuer/jti. Metadata/hints не расширяют
этот scope. Publisher обязан задать retention до expiry **всех** затрагиваемых
claims/sessions + skew; server применяет trusted issuer profile/minimum retention,
а не доверяет присланным assertion или произвольному TTL. Для новой mutation
expires_at>now. Для issuer_key конечный срок допустим только при доверенном
permanent key retirement и сохранении всех затрагиваемых claims+skew; удаление
JWKS/cache по возрасту не заменяет revoke. Если безопасный retention не доказан,
операция отвергается, а не сокращается. Недостаточный/nonfuture срок новой
mutation даёт400 invalid_request; unavailable retirement/profile health —503,
отсутствие publisher/kind права —403. Повторный отзыв никогда не сокращает ранее
сохранённый live срок. Отзыв/удаление revocation этой командой не предоставляются.

## Atomicity и retry

Epoch provision-ится независимо из trusted installation state; ответ GET лишь
подтверждает его, не переустанавливает. Current global revision publisher получает
через existing authenticated filtered GET /outgate/revocations, где cursor является
control revision. Для этого publisher profile должен отдельно разрешать GET его
собственной service identity с ограниченным issuer/recipient filter и current
read policy (даже пустой filtered snapshot несёт текущий cursor). Write permission
не даёт read автоматически. Допустим отдельный trusted control-revision provider;
без metadata source профиль неполон и CAS не отключается. Чужой service/issuer
ради чтения revision не выбирается. Receipt — прежняя operation revision и не
заменяет новый authoritative GET для следующей mutation.

После bounded parse/rate/concurrency admission и current authentication/scope:
проверить request epoch против trusted installation, key time window, затем искать
operation. Exact retry сравнивает stable authenticated actor, fixed endpoint/action,
нормализованный полный payload (включая issuer, kind, value, audience, epoch,
expected_revision, reason и expires_at). JSON field order/whitespace не меняют
operation; strings не URL/Unicode/path-normalize-ятся. Совпадающий committed key
возвращает исходный safe receipt, даже если global revision выросла или исходный
expires_at уже прошёл. В таком retry не исполняется новая mutation/CAS/retention.
Смена actor/действия/полезной нагрузки/expected_revision с тем же key —409, без
публикации результата другого actor. Scope/credential revoke не обходится retry.

Для нового key требуется exact expected_revision; mismatch409 revision_conflict.
Этот код выдаётся только после проверки, что committed key отсутствует: это
доказанный отказ без mutation. После него publisher может явно получить новый
cursor и создать новую команду/UUIDv7; automatic retry не выполняется. При
operation_conflict или неопределённом commit нельзя подменять key/полезную нагрузку.
Требование exact совпадения payload относится к уже committed operation keys;
failed CAS не сохраняется как фиктивный committed result. Transaction
атомарно коммитит nondecreasing retention, новую control revision, operation safe
result, source clock watermark и audit outbox **до200**. Capacity/batch/storage/
audit/clock failure не создают частичный отзыв; live записи не вытесняются.
Ambiguous commit/обрыв сети запрещает угадывать успех или генерировать новый key.
Допустим отдельный явно инициированный повтор с тем же key/body после current
authorization; автоматический POST/business retry не предоставляется. Нет GET
operation lookup в этом endpoint; иной метод405+Allow:POST. Epoch mismatch требует
operator recovery, а не silent reset/fallback. При revision overflow новая
операция503; codec не запрещает max uint64, поскольку committed retry допустим.

## Response и ошибки

И первый commit, и exact committed retry —200 application/json + no-store,
без compression/ETag/304, body≤8192. Receipt имеет ровно operation_id (тот же UUIDv7),
epoch (подтверждённый request fence) и revision (исходная operation revision,
не текущий GET cursor). Receipt не содержит issuer/sid/jti/audience/retention,
user claims, grant, секрет или raw policy diff. Caller проверяет exact operation/
epoch binding. Receipt сам не доказывает durable commit или authentication.

Ошибки application/json + no-store имеют ровно `code` из закрытого списка:

| HTTP | code |
|---|---|
| 400 | invalid_request |
| 401 | unauthenticated (TLS может завершиться до HTTP) |
| 403 | forbidden |
| 409 | epoch_mismatch, revision_conflict, operation_conflict, operation_expired |
| 413 | body_too_large |
| 415 | unsupported_media_type |
| 405 | method_not_allowed, Allow:POST |
| 429 | rate_limited, Retry-After:1 |
| 503 | unavailable, Retry-After:1 |

413/415/request-header parser/TLS и native timeout/reset могут завершиться до
формирования JSON; никогда не являются успешным receipt. Ошибки не раскрывают
stored payload/actor/scope, expected epoch/revision, SQL errors, raw URL/body или
credentials. Raw identifiers не попадают в logs/operation results/audit: только
safe metadata/digest; request reason/actor также не должны становиться таким
каналом. Полный JSON/schema semantic validator обязателен: schema character
limits не заменяют UTF-8 byte bounds, arithmetic/clock, UUID window или authority.

Global/per-publisher rate, nonblocking owned active limit, overall/read/write
bound≤2s и handler/store-safe Shutdown обязательны в adapter. Native cancel/stream
reset не освобождает живой callback/transaction owner и не запускает replacement
workers. Network success не обещает немедленного закрытия пользовательского
потока: доставка через filtered GET/SDK сохраняет user sync≤15s/close≤30s по ТЗ.
Credential sync≤2s/close≤5s, issuer ingestion health, production launcher/JWT/replay
и historical bootstrap/import остаются отдельными обязательными integrations.
