# Authenticated issuer ingestion

`Config.SessionRevocations` explicitly enables canonical
`POST /outgate/session-revocations` on the service TLS1.3/mTLS listener. Nil keeps
the namespace reserved404. Escaped/suffix variants remain404 and never enter
business signature/replay/dispatch. The normative contract, schema and corpus
remain in [session-revocations](../../docs/session-revocations.md).

Configure a borrowed control Store, required current issuer/kind/profile/health
Authorize callback, positive global/per-publisher token buckets, MaxActive1…1000
and optional Timeout≤2s (default2s). The shared SQLite gateway supplies its owned
control store and rejects subordinate store overrides; input config is copied.
Service grants/HMAC/browser credentials alone provide no publisher scope.
`UserPublisher` derives service actor and SPKI/serial from verified TLS state,
checks grant/source/generation/epoch transactionally before dedup, and requires
trusted retention/permanent key retirement for a new operation.

The adapter uses the pinned SDK strict request/receipt/error codecs. It enforces
exact application/json without compression, URI/header bounds, ≤100 header fields,
fixed8193-byte read bound regardless of Content-Length/chunking, no trailers,
a single canonical UUIDv7 key with age≤30days/future≤30s (checked again after
body read), exact optional strong If-Match and reason assertions. Actor/operation
cannot be selected by body or override headers. Bytes beyond8192 fail413;
malformed documents fail400. Native header/TLS/timeout rejection may precede JSON.

Safe error documents contain only the normative enum code. Conflicts distinguish
operation/epoch/revision/expired key; no stored payload, SQL error or current
cursor is disclosed. Receipts bind operation/epoch and original durable revision.
There is no automatic command retry, operation lookup or key replacement. Refresh
CAS via a separately authorized own-scope GET (or trusted revision provider),
and only explicitly initiate a new command after a known revision_conflict.

The listener installs native read/write and overall deadlines before shared
runtime readiness callbacks, taking the minimum with request/certificate bounds.
Enabling POST tightens shared ReadHeaderTimeout to its ≤2s timeout. Native HTTP/1
expiry closes the connection; HTTP/2 expiry resets the affected stream. Rate and
active rejection happen before publisher callbacks; slots stay reserved through
actual callback/transaction/body Close, including after native stream reset.
`ComposeRuntimeHandler` preserves deadlines/ownership; shared gateway runtime
failures use `RejectRuntime` for safe issuer error documents. Call ShutdownServer
(or the owning runtime Shutdown) before closing borrowed stores; a shutdown
timeout keeps live owners/stores and permits a later shutdown attempt.

Actual issuer/profile/retirement/health providers, launcher configuration,
historical bootstrap/import and credential sync≤2s remain separate work. The
pinned SDK provides the explicit bounded Publisher HTTP client. Explicit adapter availability is not production acceptance or proof
of active user-stream termination.

## Integration evidence

Native mTLS HTTP/1.1 and HTTP/2 tests publish sid, jti and issuer_key through POST,
read the publisher's separately authorized own-scope GET cursor, synchronize via
the actual pinned SDK Synchronizer and check the recipient SQLite CheckUser.
They cover unrelated identity isolation, original-receipt retry, recipient reopen
and network Full recovery. Read/write policies are independently enforced. A
revoked grant cannot recover a committed result; a fresh grant for the same actor
can recover its original receipt without replacing the key or CAS payload.

Lifecycle tests block issuer authority through native timeout, retain the active
slot, verify a sibling GET still works on the same HTTP/2 connection, and require
ShutdownServer to wait for actual callback cleanup. Late callback return cannot
commit an expired command. Separate tests check all three rate gates, safe runtime
capacity/readiness failures with the issuer deadline, verified SPIFFE identity
and immediate HTTP/1 rejection of an oversized unread upload without drain.
These checks do not claim native Windows runtime, power-loss, load/FD acceptance,
active user-stream closure, production issuer health or a shared signed QUIC
long-stream run after the real replay recovery barrier.


Pinned SDK Publisher integration uses actual NewPublisher/Publish/Shutdown,
not a replacement HTTP client or local module override. For sid/jti/issuer_key it
publishes through this endpoint, reads a separately authorized own-scope GET CAS
and synchronizes into recipient SQLite CheckUser. Safe revision_conflict allows
an explicitly initiated command after refresh; operation_conflict and current
authority failures remain distinct. A test closes the real HTTP/1 connection only
after the source committed, verifies ErrPublicationUncertain and exactly one POST,
then explicitly repeats the saved key/body to recover the original receipt without
another mutation/audit. Exact retry also succeeds after the original item expiry
and after a revoked grant is replaced for the same stable service actor. An expired
new mutation and a retry using the revoked grant are rejected. Test authority
callbacks are explicit; production issuer/profile/health integrations remain open.

For the concrete typed profile/retirement/health engine, install
`SessionRevocations.Authority` and the same `Revocations.PublicationHealth` pointer
for filtered reads. It is mutually exclusive with custom publisher Authorize.
[Issuer authority](../controlstate/issuer-authority.md) checks independent metadata
fences and trusted upper expiry bounds. No failed ingestion dependency can renew
a recipient GET heartbeat; a fresh Full is required by Synchronizer after failure.
The shared gateway also adds HealthAll to its readiness/security dependency chain.
The authenticated upstream metadata adapter and durable issuer control authority
remain required installation integrations.
