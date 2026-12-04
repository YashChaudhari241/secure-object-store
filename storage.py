"""Transactional storage for the owner-only object workflow."""

from contextlib import closing, contextmanager
import hashlib
import hmac
from pathlib import Path
import secrets
import sqlite3
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey

import crypto
from objects import Objects
import utils


class StoreError(ValueError):
    """A storage error that can be reported to the client."""


class ObjectStore:
    def __init__(self, root, quota_bytes=None):
        self.root = Path(root)
        self.quota_bytes = quota_bytes
        self.root.mkdir(parents=True, exist_ok=True)
        with self.transaction(write=True) as db:
            db.execute("""
                CREATE TABLE IF NOT EXISTS identities (
                    signing_key BLOB PRIMARY KEY,
                    encryption_key BLOB
                )
            """)
            db.execute("""
                CREATE TABLE IF NOT EXISTS accounts (
                    username TEXT PRIMARY KEY,
                    signing_key BLOB NOT NULL REFERENCES identities(signing_key),
                    list_id TEXT NOT NULL UNIQUE,
                    created_at INTEGER NOT NULL,
                    salt TEXT
                )
            """)
            # Older databases predate the salt column; add it if missing.
            if not any(column["name"] == "salt"
                       for column in db.execute("PRAGMA table_info(accounts)")):
                db.execute("ALTER TABLE accounts ADD COLUMN salt TEXT")
            db.execute("CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value BLOB NOT NULL)")
            if db.execute("SELECT 1 FROM meta WHERE key = 'salt_secret'").fetchone() is None:
                # Server secret that derives a stable decoy salt for unknown usernames,
                # so a salt lookup cannot be used to enumerate accounts.
                db.execute("INSERT INTO meta VALUES ('salt_secret', ?)", (secrets.token_bytes(32),))
            db.execute("""
                CREATE TABLE IF NOT EXISTS objects (
                    object_id TEXT PRIMARY KEY,
                    list_id TEXT NOT NULL REFERENCES accounts(list_id),
                    created_at INTEGER NOT NULL,
                    content_version INTEGER NOT NULL DEFAULT 0,
                    policy_version INTEGER NOT NULL DEFAULT 0,
                    key_epoch INTEGER NOT NULL DEFAULT 0,
                    writer_key BLOB REFERENCES identities(signing_key),
                    ciphertext BLOB,
                    headers TEXT
                )
            """)
            db.execute("CREATE INDEX IF NOT EXISTS objects_by_list ON objects (list_id)")
            # Lazy revocation and expiry set this flag; the next content write clears it.
            if not any(column["name"] == "needs_rekey"
                       for column in db.execute("PRAGMA table_info(objects)")):
                db.execute("ALTER TABLE objects ADD COLUMN needs_rekey INTEGER NOT NULL DEFAULT 0")
            db.execute("""
                CREATE TABLE IF NOT EXISTS write_audit (
                    object_id TEXT NOT NULL REFERENCES objects(object_id),
                    content_version INTEGER NOT NULL,
                    writer_key BLOB NOT NULL REFERENCES identities(signing_key),
                    recorded_at INTEGER NOT NULL,
                    PRIMARY KEY (object_id, content_version)
                )
            """)
            db.execute("""
                CREATE TABLE IF NOT EXISTS grants (
                    grant_id TEXT PRIMARY KEY,
                    object_id TEXT NOT NULL REFERENCES objects(object_id),
                    grantee TEXT NOT NULL,
                    grantee_key BLOB NOT NULL REFERENCES identities(signing_key),
                    rights TEXT NOT NULL,
                    expires_at INTEGER,
                    created_at INTEGER NOT NULL,
                    policy_version INTEGER NOT NULL,
                    signature BLOB NOT NULL,
                    UNIQUE (object_id, grantee_key)
                )
            """)
            db.execute("CREATE INDEX IF NOT EXISTS grants_by_object ON grants (object_id)")
            db.execute("CREATE INDEX IF NOT EXISTS grants_by_grantee ON grants (grantee_key)")
            # Append-only accountability log; it deliberately has no object foreign
            # key so records survive the object they describe.
            db.execute("""
                CREATE TABLE IF NOT EXISTS audit_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    object_id TEXT NOT NULL,
                    event TEXT NOT NULL,
                    actor BLOB,
                    subject TEXT,
                    policy_version INTEGER,
                    content_version INTEGER,
                    recorded_at INTEGER NOT NULL
                )
            """)
            db.execute("CREATE TABLE IF NOT EXISTS migrations (name TEXT PRIMARY KEY)")
            migration = ("legacy_files",)
            if db.execute("SELECT 1 FROM migrations WHERE name = ?", migration).fetchone() is None:
                self._import_legacy(db)
                db.execute("INSERT INTO migrations VALUES (?)", migration)

    @contextmanager
    def transaction(self, *, write=False):
        with closing(sqlite3.connect(self.root / "object_store.sqlite3")) as db, db:
            db.row_factory = sqlite3.Row
            db.execute("PRAGMA foreign_keys = ON")
            db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
            yield db

    def _legacy_object(self, object_id, owner):
        if not Objects.is_valid_id(object_id):
            raise ValueError("Invalid legacy object ID")
        data, sidecar = Objects.get_path(object_id, str(self.root))
        metadata = utils.read_json(sidecar)
        if (metadata["object_id"] != object_id or metadata["owner_public_key_b64"] != owner
                or set(metadata["acl"]) != {owner}):
            raise ValueError("Inconsistent legacy object ownership")
        return Path(data), metadata

    def _import_legacy(self, db):
        registry = self.root / "users.json"
        users = utils.read_json(registry) if registry.exists() else {}
        indexes = set()
        indexed_objects = set()
        for username, record in users.items():
            list_id = record["list_object_id"]
            owner = record["public_key_b64"]
            signing_key = utils.b64_to_bytes(owner)
            path, metadata = self._legacy_object(list_id, owner)
            if len(signing_key) != 32 or metadata.get("kind") != "ownership_index":
                raise ValueError("Invalid legacy account")
            db.execute("INSERT OR IGNORE INTO identities (signing_key) VALUES (?)", (signing_key,))
            db.execute("INSERT INTO accounts (username, signing_key, list_id, created_at) "
                       "VALUES (?, ?, ?, ?)",
                       (username, signing_key, list_id, metadata["created_at"]))
            indexes.add(list_id)
            for object_id in utils.read_json(path)["object_ids"]:
                self._import_empty_object(db, object_id, owner, list_id)
                indexed_objects.add(object_id)

        if indexes & indexed_objects:
            raise ValueError("An ownership index is listed as a legacy content object")
        # Recover an empty record left behind before the old index update committed.
        for sidecar in (self.root / "objects").glob("*/*.json"):
            object_id = sidecar.stem
            if object_id in indexes or object_id in indexed_objects:
                continue
            owner = utils.read_json(sidecar)["owner_public_key_b64"]
            matches = db.execute("SELECT list_id FROM accounts WHERE signing_key = ?",
                                 (utils.b64_to_bytes(owner),)).fetchall()
            if len(matches) != 1:
                raise ValueError("Cannot recover legacy object with ambiguous ownership")
            self._import_empty_object(db, object_id, owner, matches[0]["list_id"])

    def _import_empty_object(self, db, object_id, owner, list_id):
        path, metadata = self._legacy_object(object_id, owner)
        if path.stat().st_size or metadata.get("kind") == "ownership_index":
            raise ValueError("Only empty legacy content objects can be imported")
        db.execute("INSERT INTO objects (object_id, list_id, created_at) VALUES (?, ?, ?)",
                   (object_id, list_id, metadata["created_at"]))

    @staticmethod
    def _new_id(db):
        while True:
            object_id = Objects.new_id()
            if db.execute("""
                SELECT list_id FROM accounts WHERE list_id = ?
                UNION ALL SELECT object_id FROM objects WHERE object_id = ?
            """, (object_id, object_id)).fetchone() is None:
                return object_id

    def signup(self, username, signing_key, encryption_key, salt=None):
        if not isinstance(username, str) or not username.strip():
            raise StoreError("Username must be non-empty")
        if not isinstance(encryption_key, bytes) or len(encryption_key) != 32:
            raise StoreError("Invalid encryption public key")
        if salt is not None and (not isinstance(salt, str) or len(salt) < 12):
            raise StoreError("Invalid salt")
        try:
            X25519PrivateKey.generate().exchange(X25519PublicKey.from_public_bytes(encryption_key))
        except ValueError as exc:
            raise StoreError("Invalid encryption public key") from exc

        with self.transaction(write=True) as db:
            existing = db.execute("SELECT * FROM accounts WHERE username = ?", (username,)).fetchone()
            if existing and existing["signing_key"] != signing_key:
                raise StoreError("Username already registered")
            identity = db.execute("SELECT encryption_key FROM identities WHERE signing_key = ?",
                                  (signing_key,)).fetchone()
            if existing:
                if identity["encryption_key"] not in (None, encryption_key):
                    raise StoreError("A different encryption key is already registered")
                if identity["encryption_key"] is None:
                    db.execute("UPDATE identities SET encryption_key = ? WHERE signing_key = ?",
                               (encryption_key, signing_key))
                # Backfill the salt so the account can be recovered from another device.
                if existing["salt"] is None and salt is not None:
                    db.execute("UPDATE accounts SET salt = ? WHERE username = ?", (salt, username))
                return existing["list_id"]
            if identity:
                raise StoreError("Signing key already registered")
            list_id = self._new_id(db)
            db.execute("INSERT INTO identities VALUES (?, ?)", (signing_key, encryption_key))
            db.execute("INSERT INTO accounts (username, signing_key, list_id, created_at, salt) "
                       "VALUES (?, ?, ?, ?, ?)",
                       (username, signing_key, list_id, int(time.time()), salt))
            return list_id

    def get_salt(self, username):
        """Return the stored PBKDF2 salt for cross-device login.

        Salts are not secret, so this lookup is intentionally unauthenticated: a
        client on a new device needs the salt before it can derive its keys. For
        an unknown username we return a stable decoy salt derived from a server
        secret, so the lookup cannot distinguish registered from unknown accounts.
        """
        if not isinstance(username, str) or not username.strip():
            raise StoreError("Username must be non-empty")
        with self.transaction() as db:
            row = db.execute("SELECT salt FROM accounts WHERE username = ?", (username,)).fetchone()
            if row is not None and row["salt"]:
                return row["salt"]
            secret = db.execute("SELECT value FROM meta WHERE key = 'salt_secret'").fetchone()["value"]
        decoy = hmac.new(secret, username.encode("utf-8"), hashlib.sha256).digest()[:16]
        return utils.bytes_to_b64(decoy)

    def new(self, caller, list_id):
        with self.transaction(write=True) as db:
            if list_id is None:
                accounts = db.execute("SELECT list_id FROM accounts WHERE signing_key = ?",
                                      (caller,)).fetchall()
                if len(accounts) != 1:
                    raise StoreError("Signup or specify your ownership index")
                list_id = accounts[0]["list_id"]
            self._account(db, caller, list_id)
            object_id = self._new_id(db)
            db.execute("INSERT INTO objects (object_id, list_id, created_at) VALUES (?, ?, ?)",
                       (object_id, list_id, int(time.time())))
            return object_id

    @staticmethod
    def _account(db, caller, list_id):
        account = db.execute("SELECT * FROM accounts WHERE list_id = ? AND signing_key = ?",
                             (list_id, caller)).fetchone()
        if account is None:
            raise StoreError("Invalid object ID")
        return account

    def list_objects(self, caller, list_id):
        with self.transaction() as db:
            self._account(db, caller, list_id)
            return [row["object_id"] for row in db.execute(
                "SELECT object_id FROM objects WHERE list_id = ? ORDER BY created_at, object_id",
                (list_id,),
            )]

    def owner_index(self, caller):
        """Resolve the caller's single ownership index, e.g. when a new device
        has derived the keys but not cached the index object ID."""
        with self.transaction() as db:
            accounts = db.execute("SELECT list_id FROM accounts WHERE signing_key = ?",
                                  (caller,)).fetchall()
            if len(accounts) != 1:
                raise StoreError("Signup or specify your ownership index")
            return accounts[0]["list_id"]

    @staticmethod
    def _owned_object(db, caller, object_id, *, include_payload=False):
        columns = "objects.*" if include_payload else """
            object_id, objects.created_at, content_version, policy_version, key_epoch,
            length(ciphertext) AS ciphertext_size
        """
        row = db.execute(f"""
            SELECT {columns}, encryption_key FROM objects
            JOIN accounts USING (list_id) JOIN identities USING (signing_key)
            WHERE object_id = ? AND signing_key = ?
        """, (object_id, caller)).fetchone()
        if row is None:
            raise StoreError("Invalid object ID")
        return row

    @staticmethod
    def _object_id_bytes(object_id):
        return bytes.fromhex(object_id)

    @staticmethod
    def _load_headers(stored):
        return [] if stored is None else utils.deserialize_command(stored)["headers"]

    @staticmethod
    def _dump_headers(headers):
        return utils.serialize_command({"headers": headers})

    @staticmethod
    def _audit(db, object_id, event, *, actor=None, subject=None,
               policy_version=None, content_version=None):
        db.execute("""
            INSERT INTO audit_log
                (object_id, event, actor, subject, policy_version, content_version, recorded_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """, (object_id, event, actor, subject, policy_version, content_version, int(time.time())))

    def _sweep_expired(self, db, object_id):
        """Drop expired grants and their headers before any access decision.

        Runs on every metadata load so a grant is denied the moment it expires,
        even while the owner is offline. Remaining readers keep their headers and
        the unchanged ciphertext; the object is flagged for rekey on the next
        content write (lazy revocation). Returns True when it removed anything.
        """
        now = int(time.time())
        expired = db.execute("""
            SELECT g.grant_id, g.grantee, i.encryption_key AS enc
            FROM grants g JOIN identities i ON i.signing_key = g.grantee_key
            WHERE g.object_id = ? AND g.expires_at IS NOT NULL AND g.expires_at <= ?
        """, (object_id, now)).fetchall()
        if not expired:
            return False
        obj = db.execute("SELECT headers, policy_version FROM objects WHERE object_id = ?",
                         (object_id,)).fetchone()
        if obj is None:
            return False
        drop = {row["enc"] for row in expired}
        headers = [header for header in self._load_headers(obj["headers"])
                   if header.get("recipient_public_key") not in drop]
        policy_version = obj["policy_version"] + 1
        db.execute("UPDATE objects SET headers = ?, policy_version = ?, needs_rekey = 1 WHERE object_id = ?",
                   (self._dump_headers(headers), policy_version, object_id))
        for row in expired:
            db.execute("DELETE FROM grants WHERE grant_id = ?", (row["grant_id"],))
            self._audit(db, object_id, "expiry", subject=row["grantee"], policy_version=policy_version)
        return True

    def _resolve_access(self, db, caller, object_id, *, include_payload=False):
        """Sweep expiry, then return (row, is_owner) for a reachable object.

        Raises the same ``Invalid object ID`` used for missing objects when the
        caller is neither the owner nor a current grantee, so access checks do
        not leak whether an object exists.
        """
        self._sweep_expired(db, object_id)
        columns = "objects.*" if include_payload else """
            object_id, objects.created_at, content_version, policy_version, key_epoch,
            needs_rekey, writer_key, length(ciphertext) AS ciphertext_size
        """
        owner = db.execute(f"""
            SELECT {columns}, identities.encryption_key AS owner_enc FROM objects
            JOIN accounts USING (list_id) JOIN identities USING (signing_key)
            WHERE object_id = ? AND signing_key = ?
        """, (object_id, caller)).fetchone()
        if owner is not None:
            return owner, True
        grant = db.execute("SELECT 1 FROM grants WHERE object_id = ? AND grantee_key = ?",
                           (object_id, caller)).fetchone()
        if grant is not None:
            row = db.execute(f"SELECT {columns} FROM objects WHERE object_id = ?",
                             (object_id,)).fetchone()
            return row, False
        raise StoreError("Invalid object ID")

    @staticmethod
    def _reader_encs(db, object_id, owner_enc):
        """Encryption keys that must hold a header: the owner and every grantee."""
        encs = {owner_enc}
        for grant in db.execute("""
            SELECT i.encryption_key AS enc FROM grants g
            JOIN identities i ON i.signing_key = g.grantee_key
            WHERE g.object_id = ?
        """, (object_id,)):
            encs.add(grant["enc"])
        return encs

    @staticmethod
    def _validate_headers(headers, expected_encs):
        """Require exactly one well-formed wrapped-CEK header per expected reader."""
        lengths = {"recipient_public_key": 32, "ephemeral_public_key": 32, "nonce": 12, "wrapped_cek": 48}
        if not isinstance(headers, list) or len(headers) != len(expected_encs):
            return False
        seen = set()
        for header in headers:
            if not isinstance(header, dict) or header.keys() != lengths.keys():
                return False
            if not all(isinstance(header[field], bytes) and len(header[field]) == size
                       for field, size in lengths.items()):
                return False
            recipient = header["recipient_public_key"]
            if recipient not in expected_encs or recipient in seen:
                return False
            seen.add(recipient)
        return True

    def _recipient(self, db, grantee_key, grantee):
        """Resolve a registered recipient, binding the username to its signing key."""
        account = db.execute("SELECT username FROM accounts WHERE signing_key = ?",
                             (grantee_key,)).fetchone()
        identity = db.execute("SELECT encryption_key FROM identities WHERE signing_key = ?",
                             (grantee_key,)).fetchone()
        if (account is None or identity is None or identity["encryption_key"] is None
                or (grantee is not None and account["username"] != grantee)):
            raise StoreError("Unknown recipient")
        return account["username"], identity["encryption_key"]

    def info(self, caller, object_id):
        with self.transaction(write=True) as db:
            account = db.execute("SELECT created_at FROM accounts WHERE list_id = ? AND signing_key = ?",
                                 (object_id, caller)).fetchone()
            if account:
                return {
                    "object_id": object_id, "created_at": account["created_at"],
                    "kind": "ownership_index", "permissions": ["info", "list"],
                }
            row, is_owner = self._resolve_access(db, caller, object_id)
            base = {
                "object_id": object_id, "created_at": row["created_at"],
                "size_bytes": max(0, (row["ciphertext_size"] or 0) - crypto.CONTENT_OVERHEAD),
                "content_version": row["content_version"],
            }
            if not is_owner:
                return {**base, "permissions": ["info", "read"]}
            readers = [
                {"username": grant["grantee"], "encryption_key": grant["enc"], "rights": grant["rights"],
                 "expires_at": grant["expires_at"], "grant_id": grant["grant_id"]}
                for grant in db.execute("""
                    SELECT g.grant_id, g.grantee, g.rights, g.expires_at, i.encryption_key AS enc
                    FROM grants g JOIN identities i ON i.signing_key = g.grantee_key
                    WHERE g.object_id = ? ORDER BY g.created_at, g.grant_id
                """, (object_id,))
            ]
            return {
                **base,
                "permissions": ["info", "read", "write", "share", "revoke", "delete"],
                "policy_version": row["policy_version"],
                "key_epoch": row["key_epoch"],
                "needs_rekey": bool(row["needs_rekey"]),
                "readers": readers,
            }

    def read(self, caller, object_id):
        with self.transaction(write=True) as db:
            row, is_owner = self._resolve_access(db, caller, object_id, include_payload=True)
            if row["ciphertext"] is None:
                raise StoreError("Object has no content yet")
            return {
                "role": "owner" if is_owner else "reader",
                "content_version": row["content_version"], "writer_key": row["writer_key"],
                "ciphertext": row["ciphertext"], "headers": self._load_headers(row["headers"]),
            }

    @staticmethod
    def _valid_ciphertext(ciphertext):
        return isinstance(ciphertext, bytes) and (
            crypto.CONTENT_OVERHEAD <= len(ciphertext) <= crypto.MAX_FILE_BYTES + crypto.CONTENT_OVERHEAD
        )

    def write(self, caller, object_id, command):
        with self.transaction(write=True) as db:
            row, is_owner = self._resolve_access(db, caller, object_id)
            if not is_owner:
                raise StoreError("Invalid object ID")
            versions = (command.get("base_version"), command.get("base_policy_version"))
            if any(type(version) is not int for version in versions):
                raise StoreError("Invalid base revisions")
            if versions != (row["content_version"], row["policy_version"]):
                raise StoreError("Stale object revisions; fetch info and retry")
            if row["owner_enc"] is None:
                raise StoreError("Run signup to register your encryption key")

            ciphertext = command.get("ciphertext")
            if not self._valid_ciphertext(ciphertext):
                raise StoreError("Invalid ciphertext size")
            headers = command.get("headers")
            if not self._validate_headers(headers, self._reader_encs(db, object_id, row["owner_enc"])):
                raise StoreError("Headers must cover exactly the current readers")
            self._check_quota(db, caller, len(ciphertext), replacing=row["ciphertext_size"] or 0)

            version = row["content_version"] + 1
            # A content write always uses a fresh CEK, so it rekeys and clears any
            # pending-rekey flag left by a lazy revocation or an expiry sweep.
            db.execute("""
                UPDATE objects SET ciphertext = ?, headers = ?, writer_key = ?,
                    content_version = ?, key_epoch = key_epoch + 1, needs_rekey = 0
                WHERE object_id = ?
            """, (ciphertext, self._dump_headers(headers), caller, version, object_id))
            db.execute("INSERT INTO write_audit VALUES (?, ?, ?, ?)",
                       (object_id, version, caller, int(time.time())))
            self._audit(db, object_id, "write", actor=caller,
                        content_version=version, policy_version=row["policy_version"])
            return version

    def share(self, caller, object_id, command):
        with self.transaction(write=True) as db:
            row, is_owner = self._resolve_access(db, caller, object_id, include_payload=True)
            if not is_owner:
                raise StoreError("Invalid object ID")
            if row["ciphertext"] is None:
                raise StoreError("Write content before sharing")
            if row["owner_enc"] is None:
                raise StoreError("Run signup to register your encryption key")
            versions = (command.get("base_version"), command.get("base_policy_version"))
            if any(type(version) is not int for version in versions):
                raise StoreError("Invalid base revisions")
            if versions != (row["content_version"], row["policy_version"]):
                raise StoreError("Stale object revisions; fetch info and retry")

            grant_id = command.get("grant_id")
            grantee = command.get("grantee")
            grantee_key = command.get("grantee_key")
            rights = command.get("rights")
            expires_at = command.get("expires_at")
            signature = command.get("signature")
            if not Objects.is_valid_id(grant_id):
                raise StoreError("Invalid grant ID")
            if not isinstance(grantee, str) or not grantee.strip():
                raise StoreError("Unknown recipient")
            if rights != "read":
                raise StoreError("Unsupported rights")
            if expires_at is not None and (type(expires_at) is not int or expires_at <= int(time.time())):
                raise StoreError("Grant already expired")
            if not isinstance(grantee_key, bytes) or len(grantee_key) != 32:
                raise StoreError("Unknown recipient")
            grantee, grantee_enc = self._recipient(db, grantee_key, grantee)
            if grantee_enc == row["owner_enc"]:
                raise StoreError("Cannot share with yourself")
            owner_public = Ed25519PublicKey.from_public_bytes(caller)
            if not crypto.verify_grant(self._object_id_bytes(object_id), grant_id, grantee_key,
                                       rights, expires_at, signature, owner_public):
                raise StoreError("Invalid grant signature")
            if db.execute("SELECT 1 FROM grants WHERE object_id = ? AND grantee_key = ?",
                          (object_id, grantee_key)).fetchone():
                raise StoreError("Recipient already has access")
            if db.execute("SELECT 1 FROM grants WHERE grant_id = ?", (grant_id,)).fetchone():
                raise StoreError("Duplicate grant ID")

            headers = command.get("headers")
            expected = self._reader_encs(db, object_id, row["owner_enc"]) | {grantee_enc}
            if not self._validate_headers(headers, expected):
                raise StoreError("Headers must cover exactly the current readers")

            policy_version = row["policy_version"] + 1
            db.execute("""
                INSERT INTO grants
                    (grant_id, object_id, grantee, grantee_key, rights, expires_at,
                     created_at, policy_version, signature)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (grant_id, object_id, grantee, grantee_key, rights, expires_at,
                  int(time.time()), policy_version, signature))
            db.execute("UPDATE objects SET headers = ?, policy_version = ? WHERE object_id = ?",
                       (self._dump_headers(headers), policy_version, object_id))
            self._audit(db, object_id, "share", actor=caller, subject=grantee, policy_version=policy_version)
            return {"grant_id": grant_id, "policy_version": policy_version}

    def revoke(self, caller, object_id, command):
        lazy = bool(command.get("lazy"))
        with self.transaction(write=True) as db:
            row, is_owner = self._resolve_access(db, caller, object_id, include_payload=True)
            if not is_owner:
                raise StoreError("Invalid object ID")
            grantee_key = command.get("grantee_key")
            signature = command.get("signature")
            base_policy_version = command.get("base_policy_version")
            if not isinstance(grantee_key, bytes) or len(grantee_key) != 32:
                raise StoreError("Unknown recipient")
            if type(base_policy_version) is not int:
                raise StoreError("Invalid base revisions")
            owner_public = Ed25519PublicKey.from_public_bytes(caller)
            if not crypto.verify_revocation(self._object_id_bytes(object_id), grantee_key,
                                            base_policy_version, lazy, signature, owner_public):
                raise StoreError("Invalid revocation signature")
            if base_policy_version != row["policy_version"]:
                raise StoreError("Stale object revisions; fetch info and retry")
            grant = db.execute("SELECT grant_id, grantee FROM grants WHERE object_id = ? AND grantee_key = ?",
                               (object_id, grantee_key)).fetchone()
            if grant is None:
                raise StoreError("Recipient has no access")
            identity = db.execute("SELECT encryption_key FROM identities WHERE signing_key = ?",
                                 (grantee_key,)).fetchone()
            grantee_enc = identity["encryption_key"] if identity else None
            policy_version = row["policy_version"] + 1

            if lazy:
                # Delete the grant and its header, flag for rekey, leave the
                # ciphertext and key epoch untouched for the remaining readers.
                headers = [header for header in self._load_headers(row["headers"])
                           if header.get("recipient_public_key") != grantee_enc]
                db.execute("DELETE FROM grants WHERE grant_id = ?", (grant["grant_id"],))
                db.execute("UPDATE objects SET headers = ?, policy_version = ?, needs_rekey = 1 WHERE object_id = ?",
                           (self._dump_headers(headers), policy_version, object_id))
                self._audit(db, object_id, "revoke", actor=caller, subject=grant["grantee"],
                            policy_version=policy_version)
                return {"mode": "lazy", "policy_version": policy_version}

            # Active revocation: re-encrypt now under a fresh CEK for the readers
            # that remain, dropping the revoked reader's grant and header atomically.
            base_version = command.get("base_version")
            if type(base_version) is not int:
                raise StoreError("Invalid base revisions")
            if base_version != row["content_version"]:
                raise StoreError("Stale object revisions; fetch info and retry")
            ciphertext = command.get("ciphertext")
            if not self._valid_ciphertext(ciphertext):
                raise StoreError("Invalid ciphertext size")
            headers = command.get("headers")
            remaining = self._reader_encs(db, object_id, row["owner_enc"]) - {grantee_enc}
            if not self._validate_headers(headers, remaining):
                raise StoreError("Headers must cover exactly the current readers")
            self._check_quota(db, caller, len(ciphertext),
                              replacing=len(row["ciphertext"]) if row["ciphertext"] else 0)

            db.execute("DELETE FROM grants WHERE grant_id = ?", (grant["grant_id"],))
            version = row["content_version"] + 1
            db.execute("""
                UPDATE objects SET ciphertext = ?, headers = ?, writer_key = ?,
                    content_version = ?, key_epoch = key_epoch + 1, policy_version = ?, needs_rekey = 0
                WHERE object_id = ?
            """, (ciphertext, self._dump_headers(headers), caller, version, policy_version, object_id))
            db.execute("INSERT INTO write_audit VALUES (?, ?, ?, ?)",
                       (object_id, version, caller, int(time.time())))
            self._audit(db, object_id, "revoke", actor=caller, subject=grant["grantee"],
                        policy_version=policy_version, content_version=version)
            return {"mode": "active", "policy_version": policy_version, "content_version": version}

    def recipient_key(self, caller, username):
        """Return a registered recipient's keys so an owner can wrap a CEK for them."""
        if not isinstance(username, str) or not username.strip():
            raise StoreError("Unknown recipient")
        with self.transaction() as db:
            row = db.execute("""
                SELECT a.signing_key, i.encryption_key FROM accounts a
                JOIN identities i ON i.signing_key = a.signing_key
                WHERE a.username = ?
            """, (username,)).fetchone()
            if row is None or row["encryption_key"] is None:
                raise StoreError("Unknown recipient")
            return {"username": username, "signing_key": row["signing_key"],
                    "encryption_key": row["encryption_key"]}

    def list_shared(self, caller):
        """Object IDs currently shared with the caller, after expiring stale grants."""
        with self.transaction(write=True) as db:
            for row in db.execute("SELECT DISTINCT object_id FROM grants WHERE grantee_key = ?",
                                  (caller,)).fetchall():
                self._sweep_expired(db, row["object_id"])
            return [row["object_id"] for row in db.execute(
                "SELECT object_id FROM grants WHERE grantee_key = ? ORDER BY object_id", (caller,))]

    def _check_quota(self, db, caller, incoming, *, replacing=0):
        """Reject a write that would push the owner over their byte quota."""
        if self.quota_bytes is None:
            return
        used = db.execute("""
            SELECT COALESCE(SUM(length(ciphertext)), 0) AS total FROM objects
            JOIN accounts USING (list_id)
            WHERE signing_key = ?
        """, (caller,)).fetchone()["total"]
        if used - replacing + incoming > self.quota_bytes:
            raise StoreError("Storage quota exceeded")

    def delete(self, caller, object_id):
        """Owner-only deletion of an object, its grants, and its write history."""
        with self.transaction(write=True) as db:
            self._owned_object(db, caller, object_id)
            # grants and write_audit reference objects(object_id); clear them first.
            db.execute("DELETE FROM grants WHERE object_id = ?", (object_id,))
            db.execute("DELETE FROM write_audit WHERE object_id = ?", (object_id,))
            db.execute("DELETE FROM objects WHERE object_id = ?", (object_id,))
            self._audit(db, object_id, "delete", actor=caller)
