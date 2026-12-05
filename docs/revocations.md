# Filtered user revocations HTTPS v1

Нормативный user-профиль `GET /outgate/revocations?scope=user` на service mTLS
listener дополняет ТЗ §5.5.4 и protocol §9. Это отдельный HTTPS document,
не tunnel control message; minor/ALPN не меняются. Credential-профиль с более
коротким freshness budget задан отдельно в [credential-revocations](credential-revocations.md);
этот документ по-прежнему описывает только scope=user.
Наличие codec/schema не означает наличие production endpoint или trusted source.

## Request и полномочия

URL/CA/authority задаются доверенной deployment-конфигурацией. HTTPS TLS≥1.3 с
проверкой hostname/CA и service mTLS обязательны. Redirect, cache, proxy routing
из ответа и transport/security fallback запрещены. Endpoint не является browser,
Admin, SPA или service route. Cookie/HMAC сами по себе не дают доступа к нему.

Gateway перед чтением snapshot проверяет действующую certificate service identity,
SPKI/serial, grant binding/expiry/revocation и текущую policy. Recipient service
выводится только из этой identity, не из query/header. Запрос не может выбрать
чужой service. Источник подтверждает полноту filtered snapshot для всех issuer,
настроенных для recipient; filter включает issuer-scoped sid/jti/issuer_key отзывы,
способные затронуть его assertions/sessions. Изменение issuer/filter scope
инвалидирует delta continuity и требует Full. Cursor относится к этому exact
recipient/user scope; пропущенные чужие события не означают gap.

Разрешены только query keys `scope`, `cursor`, `epoch`, каждый ровно один раз;
unknown/duplicate keys и неполная пара cursor/epoch дают 400. `scope=user`
обязателен. Без cursor/epoch запрашивается Full. Для delta передаются последний
**durably committed** cursor и independently provisioned epoch. Они кодируются
как canonical decimal uint64 и 64 lowercase hex соответственно; zero epoch
запрещена. Epoch из ответа никогда не заменяет provisioned epoch автоматически.
GET body запрещён. Query с cursor/epoch не даёт прав и не доказывает свежесть.

## Response

200: `Content-Type: application/json`, `Cache-Control: no-store`; без compression,
ETag/304, partial 206 и pagination. Body≤65536 bytes до decoding/выделения
unbounded memory, JSON depth≤32. Ограничения действуют и на encoder. Поля ровно
по [schema](user-revocations.schema.json), unknown/duplicate keys на любой глубине,
null, trailing JSON, invalid UTF-8/unpaired surrogates запрещены. Порядок полей
не значим. Все uint64/time поля — decimal JSON strings без escapes, leading zeros,
знака или exponent; JSON numbers запрещены. Значения uint64≤18446744073709551615.
Time — whole Unix seconds 1…9223372036, не local time и не milliseconds.

| Поле | Значение |
|---|---|
| service_id | Exact recipient service identity, ASCII ID≤64 bytes |
| scope | Только `user` |
| epoch | Независимо provisioned nonzero32-byte fence, 64 lowercase hex |
| full / gap | Обязательные JSON booleans |
| base_cursor / cursor | Atomic snapshot boundary: исходный и новый cursor |
| observed_at | Watermark полного авторитетного наблюдения, не время сериализации кеша |
| valid_until | Freshness bound; для usable ответа observed_at < valid_until ≤ observed_at+30s |
| entries | Complete bounded batch, ≤4096 entries; empty array допускается, null нет |

Entry имеет ровно `kind`, `issuer`, `value`, `expires_at`. Kind — `sid`, `jti`
или `issuer_key`; issuer сравнивается exact, byte-for-byte, без URL normalization.
Issuer≤2048 UTF-8 bytes, value≤256 bytes; непустые, без C0/C1 control characters.
Expires_at>observed_at, ≤9223372036. Duplicate `(kind,issuer,value)` запрещены.
Retention покрывает все затрагиваемые claims/sessions и skew по ТЗ; source не
может сократить его для обхода полного snapshot. Schema character limits не
заменяют byte bounds, arithmetic/cursor/time и duplicate-entry проверки.

- **Full:** full=true, gap=false, base_cursor="0". Entries содержат все live
  recipient/user отзывы на cursor, включая issuer key revocations. Cursor может
  быть0 для нового пустого источника. Применение Full не откатывает сохранённые
  cursor/observed_at и не удаляет ранее известные live revocations при omission.
- **Delta:** full=false, gap=false, base_cursor точно равен запрошенному и
  сохранённому cursor; cursor≥base_cursor. Ответ содержит все ещё live отзывы
  интервала `(base_cursor,cursor]`. Равный cursor допускается только с entries=[]
  (fresh authenticated heartbeat). Отсутствие событий не запрещает продвижение
  cursor при сохранённой source continuity. Отзывов/уменьшений retention delta нет.
- **Gap:** full=false, gap=true, entries=[], valid_until=observed_at. Cursor —
  текущий source boundary, base_cursor — запрошенный; monotonicity здесь не
  утверждается. Ответ не продлевает freshness. SDK закрывает готовность и требует
  Full; epoch mismatch остаётся operator recovery, не silent reset. Нельзя
  выдавать partial batch как Full/Delta или применять gap entries.

Источник читает entries/cursor/watermark/filter как один consistent snapshot.
Если целый Full или Delta не помещается в batch/byte bound, ответ503; truncated
успешный ответ запрещён. Paged сборка требует будущего отдельного контракта.

400 — malformed request; 401 — отсутствует допустимая authentication (TLS может
завершиться до HTTP); 403 — authenticated identity/grant/scope не допущены;
405 — иной метод (Allow: GET); 429 — quota (Retry-After:1); 503 — unavailable,
stale, unprovable completeness/durability или batch/capacity bound. Ошибки имеют
no-store и не содержат sid/jti/JWT/секреты/содержимое snapshot. Никакой non-200,
включая304, не продлевает freshness. Endpoint/logging не публикуют raw entries.

## Применение SDK

Codec только проверяет структуру/семантику wire. Перед Apply доверенный fetcher
проверяет authenticated configured authority, exact recipient/scope/epoch,
Full/Delta request binding, отсутствие gap, local observed_at≤now<valid_until,
monotonic cursor/watermark и completeness. Persist entries/cursor атомарно до
использования lease. На каждом Open нужен свежий Full. При malformed/gap/epoch,
stale/source/store failure допуск fail closed; retained live entries не теряются.
User sync≤15s, активные revoked/unavailable user streams закрываются≤30s; срок
JWT/session остаётся независимым hard bound. Credential sync≤2s/close≤5s не
обеспечивается этим user-профилем. Trusted issuer ingestion, production Lookup,
scheduler и native stream cancellation должны проверяться отдельно.
