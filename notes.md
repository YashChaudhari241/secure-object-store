# Implementation status

**Implemented.** Owner-only `signup`, `new`, `list`, `info`, `write`, and `read`. Signed signup binds encryption keys. Uploads use fresh content keys and version-bound signatures. SQLite commits writes with audit records and preserves legacy IDs. Verified TLS, persistent nonce checks, and connection deadlines are in place. Local setup, the TLS smoke test, and nine unit tests passed. See [README](README.md).

## Remaining plan

1. **Sharing.** Add owner-signed grants tied to registered recipients, rights, expiry, and unique IDs. Wrap keys for readers, add `list --shared`, show grantees in owner `info`, and check current grants on every access.
2. **Revocation and expiry.** Active revoke removes access and rekeys atomically. Lazy revoke and expiry remove the grant and header immediately, preserve other readers’ headers, and rekey on the next write. Sweep idle expirations. In one transaction, check authorization and both base revisions, validate reader headers, and audit changes. Persist expiry cleanup even when it makes a mutation stale.
3. **Threat model and tests.** Specify trusted writers, in-flight reads, clock assumptions, recipient identity, and server-bound requests. Test offline expiry, remaining-reader access, old keys against new ciphertext, re-grant replay, and write/revoke races in both orders.
4. **Finish** owner-only delete, per-user quotas, and cross-device salt recovery.
