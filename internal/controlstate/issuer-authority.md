# Issuer publication authority

`NewIssuerPublicationAuthority` supplies a concrete policy/retention/health engine
for `UserPublisher`. It takes immutable trusted profiles and a required current
`Observe(ctx, exactIssuer)` adapter. No worker starts in the constructor, no issuer
metadata comes from a POST body, and no authority is inferred from a service grant.
This is an internal typed boundary, not a new network document or SDK wire type.

Profiles configure1…32 exact issuers, independently provisioned issuer Epoch and
positive MinimumRevision, explicit session publishers, and an additional subset
allowed to revoke signing keys. Service IDs and list duplicates are validated and
copied; the configuration has a1MiB raw-string budget. Skew defaults to the maximum
30s and may be explicitly tightened in whole seconds1…30 only when matching the
accepted issuer verification profile. Each profile requires MaxRetiredKeys1…1024.
Required MaxActive1…64 bounds live source calls globally; per-issuer admission is
also nonblocking and exclusive to prevent out-of-order observations. Timeout is
1s by default and may only be tightened; caller deadlines always win.

The metadata adapter must obtain an authenticated, durable, current observation
from the installed issuer/control authority, honor context, and return a detached
read-only snapshot. It receives only a configured issuer, never request TTL/value.
It must attest all of the following together:

- Independently expected epoch and current monotonic metadata revision.
- Actual observed time≤local now and future ValidUntil≤ObservedAt+5s. A cache hit
  or polling loop cannot manufacture a new health timestamp.
- Absolute SessionsNotAfter and AssertionsNotAfter bounding ALL affected still
  acceptable claims/sessions, including issuance in flight. These are not inferred
  from the submitted identifier, request expiry, arbitrary TTL or JWKS cache age.
- A complete bounded inventory of keys durably and permanently retired from
  signing/reuse, with immutable retirement times≤ObservedAt. JWKS omission is
  not permanent retirement. Retirement records must survive in the authoritative
  source independently of cache eviction or restarting this process.

The engine checks epoch/floor, freshness, time range and source clock continuity.
Semantic metadata changes require a higher revision; fresh re-attestation of the
same metadata may retain its revision. Live claim/session upper bounds may not
shrink, permanent retirements may not disappear/change, and oversize/duplicate/
malformed evidence fails closed. All data is normalized/copied before hashing;
only bounded semantic metadata participates in the revision fingerprint.

Sid and issuer_key retention use max(session, assertion bound)+skew; jti uses the
assertion bound+skew. The deadline rounds UP to a whole second. Unknown/unretired
keys provide no finite retirement proof. The storage boundary independently
checks request expiry for new mutations, never shortens a stored live retention,
and checks configured source issuer/audience and durable grant/generation fences.
Exact committed retries still require current scope and health but do not perform
new retention/CAS checks.

Policies capture a fixed source lease and process generation. A fresh observation
cannot extend an old policy. Accepted revision changes, shorter health leases, observed failures and
Close invalidate outstanding generations; UserPublisher rechecks the fence before
dedup, immediately before commit and before returning success. No external I/O
runs inside the mutation transaction. External state changes are subject to the
bounded source lease; this is not a distributed transaction with the issuer.

`Health(ctx, issuers)` observes only trusted configured issuers and rechecks every
observed generation before returning the earliest lease. `HealthAll` supplies the
shared gateway AdditionalSecurity/readiness dependency. Source errors are reduced
to ErrUnavailable; raw diagnostics and retired key IDs never enter HTTP errors.
A blocked source keeps its active/per-issuer owner until its actual return, even
after cancellation. No replacement worker, wait queue, stale cached allow or
truncated successful inventory is supplied. Close invalidates the engine; it does
not claim to have joined a blocked external callback. Stop/join owning handlers
before disposing the metadata adapter's credentials/stores.

For explicit service listeners, set `SessionRevocations.Authority` instead of a
custom Authorize callback and set `Revocations.PublicationHealth` to the SAME
pointer whenever the filtered GET is enabled. Missing/mismatched/mixed/zero/closed
authority configuration is rejected. GET retains its independent read policy and
observes the source's detached recipient issuer list before/after reading the
snapshot. Failed issuer ingestion health therefore cannot issue fresh heartbeat
success; SDK Synchronizer invalidates CheckUser until a fresh Full recovers it.
Shared SQLite gateway readiness also includes all configured issuer health.

The low-level custom Authorize callback remains available as a separate trusted
integration API, without pretending to supply this engine's metadata guards.

This engine does not implement the upstream authenticated metadata protocol,
durable issuer policy/key-management storage, historical bootstrap/import,
protected policy reload, YAML/launcher configuration, or active user-stream close.
Observe must be backed by that real authority before production launch. In-memory
revision/generation checks supplement the independent durable source/floor and do
not replace persistent anti-rollback state on restart. Native tests use an explicit
test evidence source; they are not acceptance of an arbitrary remote issuer.
