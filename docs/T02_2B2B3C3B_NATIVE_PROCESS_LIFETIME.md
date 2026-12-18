# Gate T-02.2E.3C.2B.2B.3C.3B — native process lifetime observation

Stacked on independent diagnostic claim verifier head `1806be58663efffad945c05d49bc26239730a4de` (GitHub CI #302: Python and PostgreSQL jobs passed, including independent claim negative controls, signature/challenge checks and the verifier marker). This gate adds a Linux-only, non-signaling native observation reference; no application or database changes.

## Contract

- A trusted same-process, same-PID-namespace observer obtains a PID/starttime-ticks snapshot from trusted procfs. This is a mismatch guard, not a globally unique or authenticated process identity.
- Open exactly one Linux pidfd, require close-on-exec, sample its readiness before and after checking the expected snapshot. A dead, mismatched or unavailable target fails acquisition. No PID-only fallback.
- The owned descriptor is private, noncopyable and not transferable. Observe with zero-timeout poll under the same lock used for close. A readable pidfd is exit evidence for the lifetime actually acquired; a live sample is not a continuing-alive guarantee. Unexpected masks, closed handles, foreign processes and failures are unresolved. No signals, actions or reusable authority are emitted. Use a context manager; close is idempotent and never retries a failed close. Dropping an unclosed handle is a caller resource leak, not an exit proof.
- The one-shot random reference is ephemeral. It is not the signed recovery request's lifetime reference or a durable claim identifier. Snapshot equality cannot rule out PID reuse in the same clock tick or an untrusted procfs. The handle binds the kernel-selected process at acquisition, not an external pre-acquisition identity.

## Hosted qualification

Existing Python CI discovers the new tests. They use real disposable children which exit through pipe readiness or a finite watchdog; neither the implementation nor tests send signals. Check live sampling, original exit before and after reaping, an unrelated still-live control, stale starttime mismatch, exit during acquisition, unavailable pidfd support, descriptor cleanup, copy/close controls, concurrent observation and close, invalid PID/stat inputs and ambiguous poll events. The Linux-native tests must pass on Ubuntu CI; the existing PostgreSQL/TLS regression remains mandatory.

## Remaining boundaries

No PostgreSQL backend PID/namespace/incarnation binding, authenticated snapshot source, durable claim-to-process binding, durable verifier replay control, process execution, termination, independent exit witness, failover fencing, production authority or independent acceptance. Forked/hostile same-process code, descriptor tampering and kernel or procfs compromise are out of scope. A later gate must establish authenticated binding between a durable claim and the exact native handle, and separate controls before any process action or release. No merge authorization.
