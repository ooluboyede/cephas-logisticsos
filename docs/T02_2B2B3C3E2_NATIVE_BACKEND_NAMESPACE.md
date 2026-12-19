# T-02.2E.3C.2B.2B.3C.3E.2 — Native PostgreSQL backend lifetime

Scope: the disposable hosted Linux PostgreSQL 16 Docker service, previously
qualified TLS/SCRAM reader credentials, and synthetic primary registry.
The existing target and same-role observer transactions hold the primary
registry fence while a trusted fixture-only mapper acquires the native
observation. It repeats both database samples around acquisition.

The mapper verifies the configured service image, exact container ID,
running/private PID mode, loopback-reachable published PostgreSQL port,
and host/container namespace mapping of the container's init process.
It reads the Docker process inventory (not an unrestricted host PID
search), rejects ambiguous or malformed namespace evidence, and matches
the server-reported backend PID against host procfs NSpid. Independent
container procfs supplies namespace PID and start ticks; host procfs must
agree on start ticks. The mapping is sampled again after opening the
native pidfd; the original descriptor must still report live. No sudo,
namespace entry, process signaling, or numeric PID fallback is used.

Hosted qualification includes two simultaneously held real TLS backends,
distinct native descriptors, wrong port/container identity, substituted
backend identity, stale expected epoch, an invalid start tick, and normal
client disconnect while retaining the original pidfd. The original
descriptor must report exit and the unrelated backend must remain live.
Retired sessions cannot acquire another descriptor. Closing a descriptor
makes further observation unresolved. Pure parser negative tests also run.

Trust boundary: Docker daemon administration and both procfs views are
trusted fixture inputs, not an independently administered production
witness. Image tag is not immutable supply-chain evidence. This gate
requires a direct isolated PID namespace and matching kernel time
namespace semantics; missing permissions, changed scope or ambiguity
fail closed. Pre-acquisition same-tick reuse and malicious host/server
behavior are not proven impossible. The held TLS session and repeated
evidence narrow substitution risk but do not create a durable claim or
cryptographic process incarnation. This gate does not extend the
synthetic-child lifetime binding to a real backend or qualify live HA,
cancellation, termination, capacity release, retry or execution authority.
No new workflow, schema, credential privileges or runtime grants.
Independent acceptance remains pending.
