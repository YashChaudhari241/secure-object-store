# Implementation status

**Implemented.** `signup`, `new`, `list`, `info`, `write`, `read`, `delete`, plus `share`, `revoke`, and `list --shared`. Signed signup binds encryption keys. Uploads use fresh content keys and version-bound signatures. SQLite commits writes with audit records and preserves legacy IDs. Verified TLS, persistent nonce checks, and connection deadlines are in place. Local setup, the TLS smoke test, and unit tests passed. See [README](README.md).

**This branch (`feature/lifecycle-delete-quotas-salt`) finishes remaining-plan item 4:**

- **Owner-only delete.** `delete <object id>` removes the object and its write history in one transaction; non-owners get the same `Invalid object ID` error as for a missing object.
- **Per-user quotas.** The server config may set `max_bytes_per_user`; a write that would push the owner's total ciphertext over the limit is rejected, and overwriting an object frees its old bytes.
- **Cross-device salt recovery.** Signup now stores the PBKDF2 salt server-side. A client with no local salt fetches it with an unauthenticated `get_salt` lookup before deriving keys. Unknown usernames return a stable decoy salt, so the lookup cannot enumerate accounts. (This also closes the preliminary-model gap where the salt lived only in the local client config.) A fresh client with no cached ownership index recovers it from the server (`index` command) on its first `list`, and the local setup script enables a 100 MiB default quota so R4's storage cap is on out of the box.

**This branch (`feature/sharing-revocation-expiry`) finishes remaining-plan items 1–3:**

- **Sharing.** `share <object id> <user> [--expires-in SECONDS]` adds an owner-signed grant (`crypto.sign_grant`) bound to a registered recipient, `read` rights, an optional expiry, and a unique grant id. The owner wraps the current CEK for the recipient, `list --shared` lists objects shared with the caller, owner `info` shows grantees, and every access re-checks live grants.
- **Revocation and expiry.** `revoke <object id> <user>` is active by default: the owner re-encrypts under a fresh CEK for the remaining readers and the server swaps ciphertext, drops the grant and header, and bumps both `policy_version` and `key_epoch` atomically. `revoke --lazy` drops the grant and header, bumps `policy_version`, and sets `needs_rekey` without touching the ciphertext; the next write rekeys and clears the flag. Expired grants are swept on every metadata load (`_sweep_expired`), advancing `policy_version` and flagging rekey while remaining readers keep their headers. All write/share/revoke requests carry `base_version` and `base_policy_version`, checked under one transaction, so the stale request in any race is rejected; the sweep commits even when it makes a pending mutation stale.
- **Audit and visibility.** An append-only `audit_log` records every share, revoke, expiry, write, and delete, and owner `info` lists current grantees (G5).

### Threat-model specifics (item 3)

- **Trusted writers.** Only the owner writes content; readers trust the owner as the content signer and verify the Ed25519 signature inside the ciphertext against the server-reported `writer_key`.
- **In-flight reads.** A read in progress keeps working from the version it fetched; revocation/expiry affect future accesses, and a cached CEK still decrypts ciphertext encrypted under it (a documented limit of lazy revocation).
- **Clock assumptions.** Expiry is evaluated against server time at every access and again at mutation commit, so the server, not the offline owner, enforces denial.
- **Recipient identity.** Grants bind a registered recipient's signing key and username; the server rejects unknown recipients and re-resolves the recipient on every share.
- **Server-bound requests.** Every request is signed with a fresh authenticator (timestamp + nonce, 120 s window) over the command, and the server remembers nonces to reject replays; grants and revocations additionally carry owner Ed25519 signatures over their canonical records.

New tests in `tests/test_sharing.py` cover offline expiry denial, a remaining reader during a pending rekey, a cached CEK against old vs. new ciphertext, re-grant replay, and write/revoke races in both orders plus a permission-only change invalidating a prepared upload.

## Remaining plan

_All items complete._ Item 4 shipped on `feature/lifecycle-delete-quotas-salt`; items 1–3 on `feature/sharing-revocation-expiry`.
