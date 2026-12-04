from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

import crypto
from objects import Objects
from storage import ObjectStore, StoreError
import utils


class ObjectStoreTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.signing_key = Ed25519PrivateKey.generate()
        self.owner = self.signing_key.public_key().public_bytes_raw()
        self.encryption_key = X25519PrivateKey.generate()
        self.recipient = self.encryption_key.public_key()

        self.store = ObjectStore(self.root)
        self.list_id = self.store.signup("alice", self.owner, self.recipient.public_bytes_raw())
        self.object_id = self.store.new(self.owner, self.list_id)

    def make_write(self, data, base_version=0, base_policy_version=0):
        context = crypto.object_version_context(self.object_id, base_version + 1)
        ciphertext, cek = crypto.sign_encrypt(context, data, self.signing_key)
        return {
            "base_version": base_version,
            "base_policy_version": base_policy_version,
            "ciphertext": ciphertext,
            "headers": crypto.wrap_cek(context, cek, [self.recipient]),
        }

    def test_round_trip_after_reopen(self):
        for revision, payload in enumerate((b"\x00\xffbinary", b"")):
            with self.subTest(payload=payload):
                command = self.make_write(payload, base_version=revision)
                self.assertEqual(self.store.write(self.owner, self.object_id, command), revision + 1)
                reopened = ObjectStore(self.root)
                self.assertEqual(reopened.list_objects(self.owner, self.list_id), [self.object_id])
                info = reopened.info(self.owner, self.object_id)
                self.assertEqual(info["size_bytes"], len(payload))
                self.assertEqual(info["content_version"], revision + 1)
                self.assertEqual(info["key_epoch"], revision + 1)
                record = reopened.read(self.owner, self.object_id)
                context = crypto.object_version_context(self.object_id, record["content_version"])
                cek, status = crypto.unwrap_cek(context, record["headers"], self.encryption_key)
                self.assertEqual(status, "ok")
                self.assertEqual(record["writer_key"], self.owner)
                self.assertEqual(crypto.decrypt_verify(
                    context, record["ciphertext"], cek, self.signing_key.public_key()
                ), (payload, "ok"))

    def test_non_owner_and_missing_objects_return_same_error(self):
        other_user = Ed25519PrivateKey.generate().public_key().public_bytes_raw()
        missing_id = Objects.new_id()
        for caller, object_id in ((other_user, self.object_id), (self.owner, missing_id)):
            for operation in (self.store.info, self.store.read):
                with self.subTest(operation=operation.__name__, object_id=object_id):
                    with self.assertRaisesRegex(StoreError, "^Invalid object ID$"):
                        operation(caller, object_id)
            with self.assertRaisesRegex(StoreError, "^Invalid object ID$"):
                self.store.write(caller, object_id, self.make_write(b"payload"))
        with self.assertRaisesRegex(StoreError, "^Invalid object ID$"):
            self.store.list_objects(other_user, self.list_id)

    def test_rejects_stale_policy_revision_and_extra_header(self):
        command = self.make_write(b"payload", base_policy_version=1)
        with self.assertRaisesRegex(StoreError, "Stale object revisions"):
            self.store.write(self.owner, self.object_id, command)
        command["base_policy_version"] = 0
        command["headers"].append(command["headers"][0])
        with self.assertRaisesRegex(StoreError, "Headers must cover exactly the current readers"):
            self.store.write(self.owner, self.object_id, command)
        self.assertEqual(self.store.info(self.owner, self.object_id)["content_version"], 0)

    def test_concurrent_writes_from_same_revision_cannot_both_commit(self):
        def try_write(command):
            try:
                return self.store.write(self.owner, self.object_id, command)
            except StoreError as error:
                self.assertRegex(str(error), "Stale object revisions")
                return None

        commands = [self.make_write(b"first"), self.make_write(b"second")]
        with ThreadPoolExecutor(max_workers=2) as pool:
            self.assertCountEqual(pool.map(try_write, commands), [1, None])

        with self.store.transaction() as db:
            audited = db.execute("SELECT content_version FROM write_audit").fetchall()
        self.assertEqual([row["content_version"] for row in audited], [1])

    def test_write_rolls_back_if_audit_insert_fails(self):
        self.store.write(self.owner, self.object_id, self.make_write(b"original"))
        original = self.store.read(self.owner, self.object_id)
        with self.store.transaction(write=True) as db:
            db.execute("""
                CREATE TRIGGER fail_audit BEFORE INSERT ON write_audit
                BEGIN SELECT RAISE(ABORT, 'simulated audit failure'); END
            """)
        with self.assertRaisesRegex(sqlite3.IntegrityError, "simulated audit failure"):
            self.store.write(self.owner, self.object_id, self.make_write(b"replacement", base_version=1))
        self.assertEqual(self.store.read(self.owner, self.object_id), original)

    def test_owner_only_delete_removes_object_and_history(self):
        self.store.write(self.owner, self.object_id, self.make_write(b"payload"))
        other = Ed25519PrivateKey.generate().public_key().public_bytes_raw()
        with self.assertRaisesRegex(StoreError, "^Invalid object ID$"):
            self.store.delete(other, self.object_id)
        self.store.delete(self.owner, self.object_id)
        with self.assertRaisesRegex(StoreError, "^Invalid object ID$"):
            self.store.info(self.owner, self.object_id)
        self.assertEqual(self.store.list_objects(self.owner, self.list_id), [])
        with self.store.transaction() as db:
            remaining = db.execute("SELECT COUNT(*) AS count FROM write_audit").fetchone()["count"]
        self.assertEqual(remaining, 0)

    def test_quota_blocks_write_that_would_exceed_limit(self):
        store = ObjectStore(self.root, quota_bytes=crypto.CONTENT_OVERHEAD + 4)
        with self.assertRaisesRegex(StoreError, "Storage quota exceeded"):
            store.write(self.owner, self.object_id, self.make_write(b"12345"))
        # A write within the quota still commits, and overwriting it frees the old bytes.
        self.assertEqual(store.write(self.owner, self.object_id, self.make_write(b"1234")), 1)
        self.assertEqual(
            store.write(self.owner, self.object_id, self.make_write(b"4321", base_version=1)), 2
        )

    def test_owner_index_resolves_single_account(self):
        self.assertEqual(self.store.owner_index(self.owner), self.list_id)
        stranger = Ed25519PrivateKey.generate().public_key().public_bytes_raw()
        with self.assertRaisesRegex(StoreError, "Signup or specify your ownership index"):
            self.store.owner_index(stranger)

    def test_salt_recovery_returns_stored_salt_and_stable_decoy(self):
        salt = utils.bytes_to_b64(b"0123456789abcdef")
        bob_signing = Ed25519PrivateKey.generate().public_key().public_bytes_raw()
        bob_encryption = X25519PrivateKey.generate().public_key().public_bytes_raw()
        self.store.signup("bob", bob_signing, bob_encryption, salt)
        self.assertEqual(self.store.get_salt("bob"), salt)
        # An unknown username yields a stable decoy, not an error, so lookups
        # cannot distinguish registered from unregistered accounts.
        decoy = self.store.get_salt("ghost")
        self.assertEqual(decoy, self.store.get_salt("ghost"))
        self.assertNotEqual(decoy, salt)
        self.assertEqual(len(utils.b64_to_bytes(decoy)), 16)

    def test_legacy_account_index_and_empty_object_keep_ids(self):
        legacy_root = self.root / "legacy"
        list_id, object_id = Objects.new_id(), Objects.new_id()
        owner = utils.bytes_to_b64(self.owner)
        for legacy_id, kind, data in (
            (list_id, "ownership_index", json.dumps({"object_ids": [object_id]}).encode()),
            (object_id, "content", b""),
        ):
            path, sidecar = map(Path, Objects.get_path(legacy_id, str(legacy_root)))
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
            sidecar.write_text(json.dumps({
                "object_id": legacy_id,
                "kind": kind,
                "created_at": 100,
                "owner_public_key_b64": owner,
                "acl": {owner: ["info"]},
            }))
        (legacy_root / "users.json").write_text(json.dumps({
            "alice": {"public_key_b64": owner, "list_object_id": list_id},
        }))

        imported = ObjectStore(legacy_root)
        self.assertEqual(imported.info(self.owner, list_id)["kind"], "ownership_index")
        self.assertEqual(imported.info(self.owner, object_id)["content_version"], 0)
        self.assertEqual(imported.signup("alice", self.owner, self.recipient.public_bytes_raw()), list_id)
        self.assertEqual(ObjectStore(legacy_root).list_objects(self.owner, list_id), [object_id])
