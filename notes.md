# Implementation status

**Implemented.** Owner-only `signup`, `new`, `list`, `info`, `write`, `read`, and `delete`. Signed signup binds encryption keys. Uploads use fresh content keys and version-bound signatures. SQLite commits writes with audit records and preserves legacy IDs. Verified TLS, persistent nonce checks, and connection deadlines are in place. Local setup, the TLS smoke test, and unit tests passed. See [README](README.md).

**This branch (`feature/lifecycle-delete-quotas-salt`) finishes remaining-plan item 4:**

- **Owner-only delete.** `delete <object id>` removes the object and its write history in one transaction; non-owners get the same `Invalid object ID` error as for a missing object.
- **Per-user quotas.** The server config may set `max_bytes_per_user`; a write that would push the owner's total ciphertext over the limit is rejected, and overwriting an object frees its old bytes.
- **Cross-device salt recovery.** Signup now stores the PBKDF2 salt server-side. A client with no local salt fetches it with an unauthenticated `get_salt` lookup before deriving keys. Unknown usernames return a stable decoy salt, so the lookup cannot enumerate accounts. (This also closes the preliminary-model gap where the salt lived only in the local client config.)

## Remaining plan

1. **Sharing.** Add owner-signed grants tied to registered recipients, rights, expiry, and unique IDs. Wrap keys for readers, add `list --shared`, show grantees in owner `info`, and check current grants on every access.
2. **Revocation and expiry.** Active revoke removes access and rekeys atomically. Lazy revoke and expiry remove the grant and header immediately, preserve other readers’ headers, and rekey on the next write. Sweep idle expirations. In one transaction, check authorization and both base revisions, validate reader headers, and audit changes. Persist expiry cleanup even when it makes a mutation stale.
3. **Threat model and tests.** Specify trusted writers, in-flight reads, clock assumptions, recipient identity, and server-bound requests. Test offline expiry, remaining-reader access, old keys against new ciphertext, re-grant replay, and write/revoke races in both orders.
4. **Finish** owner-only delete, per-user quotas, and cross-device salt recovery.
