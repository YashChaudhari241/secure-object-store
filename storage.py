"""Transactional storage for the owner-only object workflow."""

from contextlib import closing, contextmanager
import hashlib
import hmac
from pathlib import Path
import secrets
import sqlite3
import time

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
            db.execute("""
                CREATE TABLE IF NOT EXISTS write_audit (
                    object_id TEXT NOT NULL REFERENCES objects(object_id),
                    content_version INTEGER NOT NULL,
                    writer_key BLOB NOT NULL REFERENCES identities(signing_key),
                    recorded_at INTEGER NOT NULL,
                    PRIMARY KEY (object_id, content_version)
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

    def info(self, caller, object_id):
        with self.transaction() as db:
            account = db.execute("SELECT created_at FROM accounts WHERE list_id = ? AND signing_key = ?",
                                 (object_id, caller)).fetchone()
            if account:
                return {
                    "object_id": object_id, "created_at": account["created_at"],
                    "kind": "ownership_index", "permissions": ["info", "list"],
                }
            row = self._owned_object(db, caller, object_id)
            return {
                "object_id": object_id, "created_at": row["created_at"],
                "size_bytes": max(0, (row["ciphertext_size"] or 0) - crypto.CONTENT_OVERHEAD),
                "permissions": ["info", "read", "write"],
                "content_version": row["content_version"],
                "policy_version": row["policy_version"],
                "key_epoch": row["key_epoch"],
            }

    def read(self, caller, object_id):
        with self.transaction() as db:
            row = self._owned_object(db, caller, object_id, include_payload=True)
            if row["ciphertext"] is None:
                raise StoreError("Object has no content yet")
            return {
                "content_version": row["content_version"], "writer_key": row["writer_key"],
                "ciphertext": row["ciphertext"], "headers": utils.deserialize_command(row["headers"])["headers"],
            }

    def write(self, caller, object_id, command):
        with self.transaction(write=True) as db:
            row = self._owned_object(db, caller, object_id)
            versions = (command.get("base_version"), command.get("base_policy_version"))
            if any(type(version) is not int for version in versions):
                raise StoreError("Invalid base revisions")
            if versions != (row["content_version"], row["policy_version"]):
                raise StoreError("Stale object revisions; fetch info and retry")
            if row["encryption_key"] is None:
                raise StoreError("Run signup to register your encryption key")

            ciphertext = command.get("ciphertext")
            if not isinstance(ciphertext, bytes) or not (
                crypto.CONTENT_OVERHEAD <= len(ciphertext) <= crypto.MAX_FILE_BYTES + crypto.CONTENT_OVERHEAD
            ):
                raise StoreError("Invalid ciphertext size")
            headers = command.get("headers")
            if not self._valid_owner_header(headers, row["encryption_key"]):
                raise StoreError("Write requires one valid header for the owner")
            self._check_quota(db, caller, len(ciphertext), replacing=row["ciphertext_size"] or 0)

            version = row["content_version"] + 1
            db.execute("""
                UPDATE objects SET ciphertext = ?, headers = ?, writer_key = ?,
                    content_version = ?, key_epoch = key_epoch + 1
                WHERE object_id = ?
            """, (ciphertext, utils.serialize_command({"headers": headers}), caller, version, object_id))
            db.execute("INSERT INTO write_audit VALUES (?, ?, ?, ?)",
                       (object_id, version, caller, int(time.time())))
            return version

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
        """Owner-only deletion of an object and its write history."""
        with self.transaction(write=True) as db:
            self._owned_object(db, caller, object_id)
            # write_audit references objects(object_id); clear it before the object.
            db.execute("DELETE FROM write_audit WHERE object_id = ?", (object_id,))
            db.execute("DELETE FROM objects WHERE object_id = ?", (object_id,))

    @staticmethod
    def _valid_owner_header(headers, encryption_key):
        lengths = {"recipient_public_key": 32, "ephemeral_public_key": 32, "nonce": 12, "wrapped_cek": 48}
        if not isinstance(headers, list) or len(headers) != 1 or not isinstance(headers[0], dict):
            return False
        header = headers[0]
        return (header.keys() == lengths.keys() and header["recipient_public_key"] == encryption_key
                and all(isinstance(header[field], bytes) and len(header[field]) == size
                        for field, size in lengths.items()))
