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
