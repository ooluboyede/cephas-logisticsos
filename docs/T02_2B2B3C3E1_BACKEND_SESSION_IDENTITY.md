# T-02.2E.3C.2B.2B.3C.3E.1 — Authenticated PostgreSQL backend session identity

This disposable PostgreSQL 16 gate extends 3C.3D without changing earlier
historical or diagnostic claim records. It owns a new TLS-authenticated
`recovery_claim_reader` connection, checks the scoped synthetic primary
registry under a transaction fence, and derives its PostgreSQL backend PID
from both the driver and a server round trip. A distinct authenticated
connection with the same read role independently compares the database OID,
role OID, backend PID, exact backend-start microseconds, and server-reported
postmaster-start microseconds. The target is re-sampled while both
transactions hold the fence. All success is diagnostic and limited to those
samples; no persistent capability or automatic retry is returned.

Qualification uses two real held connections, a foreign reader/writer role
boundary, altered identity fields, invalid primary identities/epochs, and
normal session closure followed by catalog disappearance. The reader must
not be superuser or a member of pg_signal_backend. No schema, role, workflow,
dependency or production migration changes are introduced. The existing
disposable hosted PostgreSQL/TLS runner invokes the new exercise after the
historical verifier and before the primary transition tests.

A catalog PID is in the PostgreSQL server's PID namespace, not necessarily
the runner's. PostgreSQL and the trusted TLS endpoint report metadata; a
postmaster timestamp is not a cryptographic incarnation identifier. The
independent connection is not an independently administered HA witness.
The fixture reader has ordinary PostgreSQL same-role privileges; this gate
does not assert privilege isolation against a compromised same-role reader.
No OS PID namespace mapping, native backend pidfd acquisition, durable
claim binding to a real backend, actual HA/failover, process signaling,
cancellation, termination, retry, capacity release or execution authority
is established. Existing native process-lifetime observations still cover
a synthetic child only. Independent acceptance remains pending.
