# T-02.2E.3C.2B.2B.1 — signed recovery admission reference

This is an engineering-only reference, not an authenticated service or a recovery executor.
The issuer is a separately configured trusted Ed25519 public key and UUID. The controller
identity is fixed at construction. The expected request must originate from an independent
trusted target registry, not the untrusted requester. The domain-separated canonical JSON
binds all existing RecoveryRequest fields, issuer, nonce and validity window (at most 60
seconds, a proposed fixture policy). Signature verification precedes locked admission;
nonce and attempt identifiers are retained without eviction up to a fixed capacity, after
which the controller denies admission. No successful admission permits a signal, retry,
capacity release, reuse, or a claim of exit. Existing RecoveryAssessment is unchanged.

Limits: no authenticated transport, real controller process identity, trusted key enrolment,
rotation or revocation, authoritative registry, database persistence, durable clock/fence,
restart protection, independent witness, or actual process termination. Multiple controller
instances do not share replay state. Do not instantiate per request. A fresh instance loses
all replay state. Clock and expected request are trusted fixture inputs. The API is typed
Python, not a network parser. Signed authorizations are not signed action/exit evidence.
Do not deploy or merge based on targeted tests alone. Durable replay state is a later gate.
