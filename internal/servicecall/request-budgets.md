# Owned signed request budgets

`Config.Requests` optionally installs one `resourcebudget.RequestBudget` with a
positive total and per-target ceiling. All participating servers must receive the
same pointer to share capacity; separate pools are independent. A nil pool keeps
the older API behavior, and a zero/uninitialized pool fails server configuration.
The shared gateway's earlier `MaxRequests` handler/readiness cap still applies.

The listener acquires a slot after signature verification, current authorization
and selection of a dispatchable route. The key is the selected registry service,
not a caller-supplied unchecked target or an instance/version/path. All versions
and tunnels for a target therefore share its ceiling. Exhaustion returns 429 with
Retry-After: 1 before recipient resolution, replay reservation or dispatch. HTTP/1
rejects close the connection to avoid draining a slow unread upload; HTTP/2 rejects
end only that request stream. Existing caller/global rate limits remain separate.
Unauthenticated/unauthorized and unroutable requests create no target entry.

Admission is atomic and nonblocking. Total is 1–1000000; per-target is
1–2147483647 and can exceed total because both ceilings apply. Keys are bounded
opaque trusted identifiers of at most 64 bytes and are detached before retention.
There is no waiting queue, worker, expiry timer or entry for a rejected target.
Active target entries cannot exceed total; the last release removes an entry.
Stats reports owned requests and active target count without exposing identifiers.
This is a concurrency reservation, not a byte/RSS measurement or a fairness SLA.

A slot remains owned through handler execution, body reads and actual Body.Close
completion. Final response headers, EOF, context cancellation, socket close or
expiry of the existing security lease do not themselves return capacity. Because
RoundTripper permits asynchronous request-body Close after RoundTrip returns,
upload and response wrappers retain ownership separately. A Read already running
when Close returns also keeps its reference until the Read returns. Repeated Close
waits for the same close operation; no helper goroutine abandons it. New reads after
Close fail. The final owner releases the underlying idempotent lease exactly once.
A transport that never closes its supplied request body or whose Read/Close never
returns can exhaust its capacity; cancellation must not manufacture free capacity
while that work still exists. This pool does not replace runtime shutdown/store
ownership or grant additional security authority. No business retry is introduced.

`deployment.BindRequestResources` runs after `QUICTransportPlan.Bind`, taking the
explicit `MaxRequests` reservation as total and the required YAML field
`security.resource_limits.concurrency_per_target` as per-target. There is no
invented default for that field. Existing pool overrides and missing/invalid total
reservations are rejected. The constructor harness applies this binding to the
same document as HTTP, transport, state, security and connection reservations.
It leaves `streams` (open SSE/WS) and `streams_per_session` (verified user sid)
for their own lifecycle owners; neither means ordinary HTTP request concurrency.

Tests cover concurrent total/per-target acquisition and release, rejection without
new target state, separate-target admission, and real signed mTLS HTTP/1.1/HTTP/2
SSE across two listeners sharing a pool. Cancellation and blocked response cleanup,
asynchronous upload Close, a Read outliving Close, pre-dispatch failures, total
exhaustion and slow unread-upload rejection keep their expected ownership and
replay counts. Controlled dispatch/replay stores are used; this is not full signed
shared-QUIC acceptance after the real replay warmup, process load/fairness testing,
a user-session/SSE/WS count, an FD quota or participation by all future listeners.
