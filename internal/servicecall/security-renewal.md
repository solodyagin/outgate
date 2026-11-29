# Renewable signed exchange authorization

`Config.Renewal` explicitly enables gateway-side renewal for authorized signed
HTTP exchanges. Create one shared pool with `NewSecurityRenewal(RenewalOptions{...})`
and a positive `MaxActive` reservation (1–1000000). `Interval` and `Timeout` default
to one second and may only be tightened. The constructor does not enable renewal
implicitly, and a zero pool is rejected. Without renewal, the existing hard
five-second ingress lease is unchanged. This is a gateway boundary; the pinned
SDK recipient independently retains its five-second incoming-handler limit.
End-to-end long-lived signed SSE/WS is therefore not yet enabled.

A standalone server also requires `Config.RenewSecurity`. The callback checks the
same verified Call, original accepted signing-key bytes and selected Recipient,
returning a fresh, finite deadline at most five seconds away. Inputs are read-only.
It must not authenticate/rate-charge again, reserve a replay nonce, select another
route or dispatch a request. The callback must check current credentials, policy,
revocations, user assertion/session freshness and authenticated recipient lifecycle.
Expired authority cannot be revived. A valid handshake signature is not repeatedly
verified as if it were a new request; its age does not grant ongoing authorization.

`BindStateAdmission` owns this callback when a pool is supplied: custom renewal
callbacks are rejected. It rechecks the original grant/SPKI/certificate binding,
caller and recipient HMAC IDs and exact key bytes, current access policy, and
required CheckUser authority. It neither spends another caller token nor changes
the selected route, recipient or canary binding. A same-ID key replacement also
fails closed. Current user/dependency deadlines cap the result; expired assertions,
missing/stale user state and store/key errors fail closed. The selected transport
must continue enforcing its authenticated native session lifecycle independently.

Shared `gateway.OpenSQLiteRuntime` installs this durable callback and composes
replay readiness plus the same current KeyHealth/additional-security dependencies
used by tunnel admission. Their freshness deadlines also cap renewal. This does
not treat cached key presence as health or require an existing exchange to acquire
a new route/readiness decision during drain. Runtime-level custom authority
injection is rejected. Enable the pool explicitly in `gateway.Config.Service`;
there is no new YAML switch or automatic production-profile enablement in this step.

Admission, signature validation and durable replay commit keep the original short
deadline. The pool reserves before Resolve/replay/dispatch, returning 429 with
Retry-After: 1 on saturation (HTTP/1 closes instead of draining unread upload).
After commit, dispatched work uses independently timed renewable authority while
preserving the original request context, HTTP overall deadline, caller certificate
expiry, recipient ValidUntil and JWT expiry as hard bounds. Renewal applies to
ordinary signed HTTP as well as SSE: the response media type is not known at
request dispatch. Existing request/stream/transport/byte/idle limits remain active.
The renewal reservation is separate from all those budgets.

Each admitted exchange has at most one sequential checker. Its callback context
expires at the earlier of Timeout and current lease expiry. Independent expiry
and timeout callbacks cancel native work even if a checker ignores cancellation;
no queue, replacement checker or per-tick worker accumulation is created. A bad,
late, expired or overlong lease terminates the exchange. Before response headers,
security loss may terminate the connection; after headers it aborts the response,
without another HTTP response, replay refund or business retry.

Serve the prepared Server with its ConnContext intact. On security loss the
HTTP/1 connection closes; HTTP/2 aborts only the affected stream. Established
response I/O also stops at hard expiry even while a checker is blocked. The
prepared Handler/ComposeRuntimeHandler preserve per-listener handler ownership.
Use `ShutdownServer(ctx, server)` before closing borrowed stores from
`OpenSQLiteServer`; plain `http.Server.Shutdown` can report completion after an
HTTP/2 reset while its handler/checker is still alive. A canceled shutdown wait
leaves stores owned and may be retried. `servicecall.SQLiteRuntime` uses this guard;
shared gateway additionally retains its own handler/store ownership.

Handler completion joins an outstanding checker. Request/stream/renewal capacity
also remains reserved through actual upload/response Close and all started Read
calls, including asynchronous transport cleanup. EOF, cancellation and socket
close do not manufacture capacity. Noncooperative callbacks/bodies may hold their
reserved capacity; they cannot create unbounded replacement workers or allow
stores to close beneath them. Pool Active exposes only an owned count.

Checks include real external mTLS HTTP/1.1 and HTTP/2 SSE lasting six seconds with
real SQLite grant/policy/key queries, one dispatch/nonce/resolution, revocation,
key-byte and policy changes, stale/missing user authority, independent blocked
checker timeout and hard expiry, native stream closure, pool saturation before
replay, and safe store shutdown/retry after an HTTP/2 reset. The transport/replay
in these exchange tests are controlled. SDK recipient renewal, full shared QUIC
acceptance after real replay warmup, WebSocket/Hijacker, FD/load/fairness and native
Windows runtime acceptance remain separate work. No wire/schema or dependency
change is made, and no production acceptance is claimed.
