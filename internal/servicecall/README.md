# Подписанный вход gateway

`NewServer` создаёт выделенный HTTP listener для `outgatecall`. Обязательный `AllowedAuthorities` задаёт точные Host/:authority с разрешёнными портами: чужой Host получает 421 до authenticate/policy/replay. Пустой, невалидный или содержащий дубли allowlist отклоняется при создании сервера. Он требует TLS 1.3 и клиентский сертификат от заданного service CA. SPIFFE URI SAN задаёт caller service/instance. `Authenticate` проверяет grant ID, SPKI, отзыв, ключ и лимит caller по состоянию gateway. `Authorize` проверяет текущую policy для подписанных target/path/method, разрешение фонового вызова или JWT-делегирования и отзыв пользователя. Вызов получает срок допуска до пяти секунд и до истечения сертификата или JWT. Runtime callbacks должны работать с актуальными данными и соблюдать отмену context.

После HMAC и issuer JWT listener проверяет подписанную route revision и выбирает маршрут через registry. `Resolve` возвращает ключ получателя и bound transport для точного session handle. Gateway формирует отдельную подпись `outgategateway` для выбранных instance/version/mount, сохраняет escaped URI, исходный query и подписанный пользовательский контекст, а forwarded-поля формирует из ingress. Тело передаётся потоково через выбранный транспорт. Повторный выбор экземпляра и повторная отправка после ошибки отсутствуют.

`OpenSQLiteServer` открывает заранее подготовленный [SQLite verifier store](https://github.com/solodyagin/outgate-sdk/tree/06595216008abf762874ee695bda0a6c269bc25e/replay). Listener проверяет readiness хранилища и резервирует nonce до отправки запроса. После commit он повторно проверяет срок допуска, revision, маршрут и выбранную сессию. При смене владельца более длинного маршрута запрос отклоняется, reservation сохраняется. Повтор и неверная подпись дают 401, запрет политики — 403, устаревшая revision — 409, исчерпание caller quota — 429, недоступность или общая replay quota — 503.

Launcher открывает отдельный TCP listener и поставляет актуальные control/revocation callbacks; lifecycle HTTP/SQLite и квоты соединений может обслуживать `OpenSQLiteRuntime`. Для strip-сессий с включённым response mount rewrite listener сам разрешает локальный `Location` относительно локального URL и добавляет выбранный mount, сохраняя query/fragment и escaping. Абсолютные HTTP(S) URL и network-path ссылки сохраняются; невалидные/небезопасные значения и несколько Location дают 502 до отправки headers. Явные cookie Path получают mount, остальные атрибуты и отдельные Set-Cookie сохраняются; `__Host-` остаются общими для хоста с Path=/, поэтому имена cookie сервисов должны исключать коллизии. Тела, Link и Refresh не меняются. Необязательный `RewriteResponse` заменяет встроенную обработку и обязан соблюдать те же правила; preserve и явно отключённый rewrite не обрабатываются. `Config.Revocations` явно включает authenticated user GET endpoint; если оба GET scopes выключены, revocations также reserved404. См. [revocations](revocations.md). `Config.CredentialRevocations` независимо включает [credential GET](credential-revocations.md) с permanent owner tombstones. `Config.SessionRevocations` отдельно включает authenticated issuer POST через transactional UserPublisher; [issuer ingestion](session-revocations.md). Внешний browser listener, полноценный gateway launcher и PostgreSQL остаются отдельной работой.

Локальные проверки включают реальные mTLS-соединения, повтор nonce, неверную подпись, смену маршрута в момент commit, SQLite recovery barrier и сквозную передачу на BoundSession по QUIC/HTTP3 с независимой проверкой новой подписи у получателя.

`OpenSQLiteRuntime` связывает этот listener с заранее provisioned SQLite и положительными `ConnectionLimits` (общий лимит и на IP). `Serve` принимает plain TCP listener и обслуживает только TLS, закрывая лишние соединения до handshake; IPv4 и IPv4-mapped IPv6 считаются одним IP. Runtime владеет listener после первого успешного запуска `Serve`. `Shutdown(ctx)` прекращает приём и дожидается handlers перед закрытием replay store. Если срок shutdown истёк, store остаётся открытым; нужно повторить Shutdown после завершения запросов. Это также обязательно после ошибки Serve. Отсутствующая DB не создаётся автоматически, recovery barrier сохраняется. Лимиты относятся к этому listener; участие остальных ingress в общих budgets, per-IP request rate и полный deployment launcher остаются отдельной работой. Shared connection/byte budget и listener-global signed rate подключаются явно.

## Durable admission

`BindStateAdmission(config, StateConfig{...})` подключает открытый `controlstate.Store` к Authenticate/Authorize/Resolve и post-commit Revalidate. Перед привязкой задайте Resolve для доверенного живого transport и очистите custom Authenticate/Authorize/Revalidate: смешанные callbacks отклоняются. Результат передаётся в `NewServer` либо `OpenSQLiteRuntime`; binding не закрывает control store. После остановки всех использующих его listeners/sessions runtime закрывает control state отдельно.

StateConfig требует accepted HMAC key source с exact leg/service/key ID и конечным NotAfter, а также фиксированный caller→rate-limit map (максимум 256 сервисов, положительные PerSecond/Burst до 1 000 000). Token buckets имеют общий лимит на caller service, начальный burst, ограниченное число entries и не создают записи для неизвестных identity. Rate limit применяется один раз до control DB и key source. Keys callback соблюдает context, возвращает неизменяемый accepted snapshot и не выбирает чужой service по key-ID hint; возвращаемые secrets копируются, поддерживаются размеры 32–4096 bytes. Startup keyring/config mapping реализованы отдельными компонентами; rotation и per-IP request rates остаются работой launcher. Listener-global rate задаёт Config.GlobalRate.

Caller admission сверяет реальный TLS SPKI и certificate serial (lowercase hex) с durable grant, lifetime и service/SPKI/certificate/grant revocations, затем accepted outgatecall key и HMAC-key revocations. Policy использует `Call.RawURI`, исходный подписанный URI; `Call.Path` уже декодирован и не подаётся во второй decoder. До dispatch проверяются stored public-path/method/user/background rules и internal-only restrictions. HasUser допускается только после SDK JWT verifier; дополнительно обязателен CheckUser с актуальной issuer/session/jti revocation проверкой и конечным сроком. Без CheckUser user-вызовы запрещены. Ошибка/отсутствие lease не превращаются в background/system identity.

После durable replay commit listener заново проверяет тот же caller/grant/key, policy/user state, выбранный recipient service/key и deadline. Изменённые key bytes при прежнем ID отклоняются; другой transport или повторная отправка не выбираются. `Recipient.ValidUntil` дополнительно ограничивает exchange сроком получателя/его accepted key. Срок запроса — минимум 5s ingress lease, caller certificate/grant/key, recipient key/explicit ValidUntil и user lease/JWT, дополнительно ограниченные HTTP deadlines. Положительная ревизия, изменившаяся из-за постороннего control mutation, сама по себе не блокирует вызов: выполняются актуальные проверки разрешения.

Это подключение signed HTTPS ingress, а не admission QUIC registration. Resolve по-прежнему обязан поставить transport, уже связанный с проверенными recipient TLS/grant/session и их lifecycle deadline; binding дополнительно сверяет текущий recipient HMAC key/service revocations. Durable route publication/resync, registration generation high-water и one-live-session, explicit runtime revocation fanout, полноценный keyring/config loader и launcher ещё не реализованы. Без явного Config.Renewal exchanges ограничены коротким security deadline; gateway-side renewal описан ниже, SDK recipient renewal и сквозные долгие SSE/WS ещё не завершены.

Тесты используют реальные mTLS и SQLite control state с управляемым replay store, включая изменение durable revocation/policy в момент replay commit. Они проверяют запрет dispatch без reselect/повтора, signed recipient verification, raw percent URI без повторного decode, rate limit до чтения закрытой DB/keys, lease deadlines и отсутствие user fallback. Recovery barrier настоящего SQLite replay проверяется отдельными существующими тестами. Полная production acceptance обоих SQLite stores после recovery barrier и native Windows остаётся отдельной проверкой.


## HTTPS discovery

После `BindStateAdmission` служебный mTLS-слушатель принимает
`GET /outgate/discovery/services/{service_id}`. Проверенный сертификат и публичный
`X-Outgate-Deployment-Grant-ID` привязываются к текущему grant. Grant, отзывы и
правило caller → target проверяются в одной SQLite-транзакции. Любое разрешающее
правило для пары даёт право прочитать активированные mounts и route revision.
При изменении control revision во время подготовки ответа клиент получает 503.
Запросы discovery расходуют общие лимиты слушателя и caller. Они обходятся без
HMAC, резерва nonce и обращения к обработчику сервиса. При последующем вызове
gateway отдельно проверяет подпись, политику вызова и ожидаемую route revision.

## HTTP admission и deadlines

`Config.GlobalRate` добавляет listener-global signed request bucket перед дорогими
проверками; shared runtime сохраняет gate перед readiness и списывает токен один раз.
`Config.HTTP` задаёт header/body-idle/optional overall budgets, ограниченные прежним
security lease. Тела не буферизуются целиком, timeout отменяет exchange без retry.
См. [точные границы и проверки](http-policy.md).

`Config.Requests` подключает общий total/per-target pool для authorized exchanges
до recipient resolution/replay/dispatch. Он сохраняет слот до фактического окончания
handler и body Read/Close, включая асинхронный upload Close после RoundTrip.
См. [request budgets и YAML binding](request-budgets.md).

`Config.Streams` подключает общий SSE pool с total и verified issuer+sid ceilings.
Admission выполняется по окончательному Content-Type до отправки response headers,
после dispatch; переполнение даёт 429 без retry. Слот удерживается до фактической
очистки exchange. См. [SSE quotas и ограничения](stream-budgets.md).

`Config.Renewal` явно включает bounded gateway-side security renewal после durable
admission. `BindStateAdmission` переустанавливает authority по тем же grant/key bytes,
policy и user state без повторного dispatch/nonce; shared gateway добавляет актуальные
replay/KeyHealth checks. При использовании низкоуровневого `OpenSQLiteServer` сначала
вызовите `ShutdownServer`, затем закрывайте заимствованные stores: reset HTTP/2 stream
не доказывает завершение handler/checker. См. [renewal, native expiry и ownership](security-renewal.md).


Issuer ingress `/outgate/session-revocations` и его suffix/escaped namespace
reserved404 до отдельного authenticated POST adapter. Нормативный
[mutation contract](../../docs/session-revocations.md) и SDK codec не включают
publisher authorization или durable mutation автоматически.

`Config.ManagedIssuer` явно подключает shared SDK managed issuer и bounded
unknown-kid refresh через delivery.VerifyContext с admission context≤5s/parent/
certificate bound. HMAC/expected binding проверяются до fetch, вся доставка
повторно проверяется локально после него. `Config.Issuer` остаётся local-only;
совместное задание запрещено. Source Run/Shutdown принадлежат composition;
initial/expired cache не восстанавливается business request. Authorize, durable
replay, Revalidate и единственный dispatch сохраняют независимые проверки.
