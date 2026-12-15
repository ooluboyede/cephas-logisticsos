# T-02.2E.3C.2B.2B.2 — storage fixture candidate (A)

Isolated PostgreSQL 16 admission ledger, with unique nonce and attempt keys,
role-bound tenant/BU RLS, database-clock admission checks, append-only runtime
privileges and a generated SHA-256 payload digest. Each committed row records
one admission event; no mutable state machine or executor is exposed.

This fixture uses synthetic bytes and signatures and socket-only trust in a
network-disabled disposable container. It deliberately does not establish
signature verification at the database boundary, trusted role provisioning,
TLS, external identity, clock rollback protection, ambiguous commit
reconciliation, or production authentication. The authorized fixture writer
can manufacture rows; unique-key conflicts may leak existence across scopes.
Expiry is checked at insertion, not at commit; database time is not an external
trusted time source. Generated hashes are not independent tamper evidence.
Owners/superusers are outside the append-only guarantee. No production migration
or role manifest has been modified. Do not use this fixture as a production API.

The next subgate must connect signed request validation to the durable journal,
verify authenticated identity and scope, handle uncertain commits without retry,
and qualify real TLS, independent audit and restart/concurrency boundaries.
