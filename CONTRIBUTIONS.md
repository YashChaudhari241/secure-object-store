# Contributions

We split the work into four parts. Each member's comment below describes the
part they worked on. (Each entry was committed by its author.)

## San Yi — Storage, access control, sharing & revocation (`storage.py`)

I built the SQLite storage layer and access control: the schema and
transactions, owner-signed share grants (recipient, read rights, unique ID,
optional expiry) with per-reader key headers, and both revocation modes —
active (swap the re-encrypted ciphertext, drop the grant/header, bump policy
version and key epoch) and lazy (drop the grant/header, flag rekey, leave the
ciphertext). I also added the expiry sweep that denies access even while the
owner is offline, the base-version/base-policy stale checks for write/revoke
races, header-set validation, the audit log, quotas, delete, and salt and
ownership-index recovery.

## Yash Chaudhari — Server, transport & request authentication (`server.py`, `utils.py`)

I built the server and wire protocol: the TLS server, length-prefixed JSON
framing with a 32 MiB cap, handshake and request-frame deadlines, and a bounded
worker pool so one client cannot exhaust resources. I wrote the command
dispatch and the request authentication that verifies each Ed25519 authenticator
and records nonces in a persistent table to block replays for the 120-second
window, plus the unauthenticated salt lookup a new device needs before it has
keys.

## Paras Mittal — Client-side cryptography (`crypto.py`)

I built the cryptographic core: deriving the Ed25519 signing and X25519
encryption keys from account credentials (PBKDF2 then HKDF), per-version
sign-then-encrypt with a fresh AES-GCM content key bound to the object ID and
version, CEK wrapping and unwrapping via ephemeral X25519 and HKDF so each
reader gets its own key header, the request authenticators (timestamp + nonce),
and the owner-signed grant and revocation records.

## Paresh Devlekar — Client CLI, tests, tooling & docs (`client.py`, `tests/`, `scripts/`, `README.md`)

I built the client CLI (signup, new, list, info, read, write, delete, share,
revoke, list --shared) with per-command signing and the cross-device salt and
ownership-index recovery. I wrote the crypto, storage, and sharing/revocation
test suites — including offline expiry, remaining-reader access during a
pending rekey, a cached CEK against old vs new ciphertext, replayed shares, and
write/revoke races in both orders — plus `setup-local.sh`, the end-to-end
`smoke-test.sh`, and the README.
