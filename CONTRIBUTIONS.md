# Contributions

We split the work into four parts. Each member's comment describes the part
they worked on.

## San Yi — Storage and access control

I owned how objects and permissions are stored and enforced. An object keeps
versioned ciphertext, a key header per reader, and its grants together. Sharing
grants are owner-signed and can expire; revocation is either active, which
re-encrypts under a new key for the remaining readers at once, or lazy, which
removes access immediately and defers re-encryption to the next write. Expired
grants are dropped the moment someone touches the object, so access ends even
while the owner is offline, and version checks reject a write and a revocation
that race each other.

## Yash Chaudhari — Server, transport, and request authentication

I owned how clients reach the server safely. Traffic runs over TLS in
size-bounded, length-framed messages with strict timeouts, and a limited pool
of workers keeps one client from starving the rest. Every request carries a
signed, timestamped, single-use token; the server checks the signature and
remembers the token so a captured request cannot be replayed within its short
validity window.

## Paras Mittal — Client-side cryptography

I owned the encryption so the server only ever sees ciphertext. Each account's
keys come deterministically from its credentials. Content is signed and sealed
under a fresh key for every version, tied to the object and version so a stored
copy cannot be passed off as a different one. That content key is sealed
separately for each authorized reader, and owners sign the records that grant
or revoke access.

## Paresh Devlekar — Client interface, testing, and tooling

I owned the user-facing client and how we verify the system. The client drives
the full object lifecycle and sharing, signs each command, and lets a new
device start from only a username and password. I wrote the tests that pin down
the security properties — denial after expiry, a remaining reader keeping
access, an old key failing on new content, replays being rejected, and racing
changes resolving safely — and the scripts that stand up and exercise a local
deployment end to end.
