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

Actual issuer/profile/retirement/health providers, launcher configuration, an SDK
publisher HTTP client, historical bootstrap/import and credential sync≤2s remain
separate work. Explicit adapter availability is not production acceptance or proof
of active user-stream termination.
