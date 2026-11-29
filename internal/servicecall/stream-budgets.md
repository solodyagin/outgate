# Signed SSE stream budgets

`Config.Streams` optionally shares one `resourcebudget.StreamBudget` between signed
listeners. A nil pointer leaves this boundary unconfigured; an uninitialized pool
is rejected. Total open streams and streams per verified user session are separate
from ordinary request/target, connection, byte and transport limits. All existing
ceilings and authorization deadlines continue to apply.

The listener recognizes SSE from the final response Content-Type, after negotiated
mount/custom response rewriting and before forwarding headers or reading the body.
The media type is case insensitive; parameters and duplicate Content-Type fields
cannot hide an SSE value. Accept is not trusted for classification. HEAD, 204 and
304 responses do not open SSE streams. Ordinary responses do not consume this pool.
The SSE response therefore has already spent its replay nonce and dispatched its
business request when admission occurs. Exhaustion closes that response body and
returns 429 with Retry-After: 1; HTTP/1 closes the connection to avoid draining a
possibly unread upload. There is no retry or nonce refund. A downstream operation
may already have happened even when the caller receives 429. Request admission
before dispatch remains a separate boundary.

The user key is the exact verified JWT issuer+sid pair, obtained after SDK delivery
verification and current authorization. The same pair shares a ceiling across
callers, targets, token IDs and participating listeners; separate issuers do not
collide. Background streams consume total capacity without inventing a session.
Raw headers and unverified identity hints never create session entries. Trusted
keys are bounded to the verifier's issuer/sid limits (2048/128 bytes), cloned only
on successful admission, and removed after the last owned lease. Both limits are
positive integers up to 2147483647, matching the configuration schema; neither
implies preallocation. Session entries cannot outnumber owned streams. Stats
exposes counts only. No queues, workers or expiry timers are created by the pool.

A stream reservation uses the same reference owner as the exchange, retaining
capacity through handler completion, upload and response Close, and all started
Read calls. Headers, EOF, disconnect, context cancellation or expiry alone cannot
free a still-active owner. This includes asynchronous upload Close after RoundTrip
returns, even after the response is finished. A noncooperative transport/body may
hold its quota until cleanup actually returns. The pool does not add background
cleanup goroutines or substitute for runtime shutdown/store ownership.

`deployment.BindStreamResources` maps `security.resource_limits.streams` and
`streams_per_session`, using their schema defaults 1000/10 when omitted. Explicit
pool overrides are rejected. The shared constructor harness binds this pool from
the same YAML as transport, request, HTTP, connection, state and security policy.
Sharing requires passing the same pointer to all participants, not constructing
separate pools with the same limits.

This boundary covers signed SSE. WebSocket/Hijacker, external browser ingress,
BindUserSession/revocation endpoints, SDK recipient renewal and FD accounting remain
unfinished. With no explicit [gateway-side renewal](security-renewal.md), the signed
security lease remains at most five seconds. The pinned SDK recipient still has its
independent five-second boundary; these quotas do not enable end-to-end long-lived streams.
The schema's global SSE/WS capacity is not yet enforced across every future
listener or transport. No process RSS, load/fairness or production acceptance is
claimed.

Tests cover concurrent admission/release, total/session isolation, issuer separation,
bounded keys and cleanup, defaults/overrides, real signed mTLS HTTP/1.1 and HTTP/2
with JWTs across two listeners, blocked response Close after cancellation,
asynchronous upload ownership, Read outliving Close, ordinary/bodyless responses
under a full pool, and response media-type classification. Dispatch/replay stores
in these tests are controlled; they do not establish full shared QUIC acceptance
after the real durable replay recovery barrier or native Windows runtime behavior.
