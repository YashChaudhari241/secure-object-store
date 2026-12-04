"""Sharing, revocation, and expiry tests for the expanded threat model."""

from pathlib import Path
from tempfile import TemporaryDirectory
import time
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

import crypto
from objects import Objects
from storage import ObjectStore, StoreError


class SharingTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.store = ObjectStore(self.root)

        self.alice_sign = Ed25519PrivateKey.generate()
        self.alice = self.alice_sign.public_key().public_bytes_raw()
        self.alice_enc = X25519PrivateKey.generate()
        self.list_id = self.store.signup(
            "alice", self.alice, self.alice_enc.public_key().public_bytes_raw()
        )
        self.bob_sign, self.bob_enc = self._make_user("bob")
        self.bob = self.bob_sign.public_key().public_bytes_raw()
        self.object_id = self.store.new(self.alice, self.list_id)
        self._write(b"v1")

    # -- helpers -----------------------------------------------------------

    def _make_user(self, name):
        signing = Ed25519PrivateKey.generate()
        encryption = X25519PrivateKey.generate()
        self.store.signup(name, signing.public_key().public_bytes_raw(),
                          encryption.public_key().public_bytes_raw())
        return signing, encryption

    def _object_id_bytes(self):
        return bytes.fromhex(self.object_id)

    def _write_request(self, info, data, readers):
        version = info["content_version"] + 1
        context = crypto.object_version_context(self.object_id, version)
        ciphertext, cek = crypto.sign_encrypt(context, data, self.alice_sign)
        keys = [self.alice_enc.public_key()] + [reader.public_key() for reader in readers]
        return {
            "base_version": info["content_version"],
            "base_policy_version": info["policy_version"],
            "ciphertext": ciphertext,
            "headers": crypto.wrap_cek(context, cek, keys),
        }

    def _write(self, data, readers=()):
        info = self.store.info(self.alice, self.object_id)
        return self.store.write(self.alice, self.object_id, self._write_request(info, data, readers))

    def _share_request(self, info, record, name, grantee_sign, grantee_enc, expires_at=None):
        context = crypto.object_version_context(self.object_id, info["content_version"])
        cek, status = crypto.unwrap_cek(context, record["headers"], self.alice_enc)
        self.assertEqual(status, "ok")
        new_headers = list(record["headers"]) + crypto.wrap_cek(context, cek, [grantee_enc.public_key()])
        grant_id = Objects.new_id()
        grantee_key = grantee_sign.public_key().public_bytes_raw()
        signature = crypto.sign_grant(self._object_id_bytes(), grant_id, grantee_key,
                                      "read", expires_at, self.alice_sign)
        request = {
            "grantee": name, "grantee_key": grantee_key, "rights": "read", "expires_at": expires_at,
            "grant_id": grant_id, "signature": signature,
            "base_version": info["content_version"], "base_policy_version": info["policy_version"],
            "headers": new_headers,
        }
        return request, grant_id

    def _share(self, name, grantee_sign, grantee_enc, expires_at=None):
        info = self.store.info(self.alice, self.object_id)
        record = self.store.read(self.alice, self.object_id)
        request, grant_id = self._share_request(info, record, name, grantee_sign, grantee_enc, expires_at)
        self.store.share(self.alice, self.object_id, request)
        return grant_id

    def _active_revoke_request(self, info, record, grantee_sign, remaining):
        old_context = crypto.object_version_context(self.object_id, record["content_version"])
        cek, status = crypto.unwrap_cek(old_context, record["headers"], self.alice_enc)
        self.assertEqual(status, "ok")
        plaintext, status = crypto.decrypt_verify(
            old_context, record["ciphertext"], cek, self.alice_sign.public_key()
        )
        self.assertEqual(status, "ok")
        new_version = record["content_version"] + 1
        new_context = crypto.object_version_context(self.object_id, new_version)
        new_ciphertext, new_cek = crypto.sign_encrypt(new_context, plaintext, self.alice_sign)
        keys = [self.alice_enc.public_key()] + [reader.public_key() for reader in remaining]
        grantee_key = grantee_sign.public_key().public_bytes_raw()
        signature = crypto.sign_revocation(self._object_id_bytes(), grantee_key,
                                           info["policy_version"], False, self.alice_sign)
        return {
            "lazy": False, "grantee_key": grantee_key,
            "base_version": record["content_version"], "base_policy_version": info["policy_version"],
            "ciphertext": new_ciphertext, "headers": crypto.wrap_cek(new_context, new_cek, keys),
            "signature": signature,
        }

    def _active_revoke(self, grantee_sign, remaining=()):
        info = self.store.info(self.alice, self.object_id)
        record = self.store.read(self.alice, self.object_id)
        return self.store.revoke(self.alice, self.object_id,
                                 self._active_revoke_request(info, record, grantee_sign, remaining))

    def _lazy_revoke(self, grantee_sign):
        info = self.store.info(self.alice, self.object_id)
        grantee_key = grantee_sign.public_key().public_bytes_raw()
        signature = crypto.sign_revocation(self._object_id_bytes(), grantee_key,
                                           info["policy_version"], True, self.alice_sign)
        return self.store.revoke(self.alice, self.object_id, {
            "lazy": True, "grantee_key": grantee_key,
            "base_policy_version": info["policy_version"], "signature": signature,
        })

    def _decrypt_as(self, caller, encryption_key):
        record = self.store.read(caller, self.object_id)
        context = crypto.object_version_context(self.object_id, record["content_version"])
        cek, status = crypto.unwrap_cek(context, record["headers"], encryption_key)
        if cek is None:
            return None, status
        return crypto.decrypt_verify(context, record["ciphertext"], cek, self.alice_sign.public_key())

    def _expire_grants(self):
        """Simulate time passing so outstanding grants are past their expiry."""
        with self.store.transaction(write=True) as db:
            db.execute("UPDATE grants SET expires_at = ? WHERE object_id = ?",
                       (int(time.time()) - 1, self.object_id))

    # -- tests -------------------------------------------------------------

    def test_share_lets_recipient_read_and_lists_grant(self):
        self._share("bob", self.bob_sign, self.bob_enc)
        info = self.store.info(self.alice, self.object_id)
        self.assertEqual([reader["username"] for reader in info["readers"]], ["bob"])
        self.assertEqual(self.store.list_shared(self.bob), [self.object_id])
        self.assertEqual(self._decrypt_as(self.bob, self.bob_enc), (b"v1", "ok"))
        # A reader may read and info but not write.
        self.assertEqual(self.store.info(self.bob, self.object_id)["permissions"], ["info", "read"])
        with self.assertRaisesRegex(StoreError, "^Invalid object ID$"):
            self.store.write(self.bob, self.object_id,
                             self._write_request(info, b"x", readers=[]))

    def test_expiry_denies_recipient_while_owner_offline(self):
        self._share("bob", self.bob_sign, self.bob_enc, expires_at=int(time.time()) + 1000)
        self.assertEqual(self._decrypt_as(self.bob, self.bob_enc), (b"v1", "ok"))

        self._expire_grants()
        # The server denies Bob the moment the grant expires, with no owner action.
        with self.assertRaisesRegex(StoreError, "^Invalid object ID$"):
            self.store.read(self.bob, self.object_id)
        info = self.store.info(self.alice, self.object_id)
        self.assertEqual(info["readers"], [])
        self.assertTrue(info["needs_rekey"])

    def test_remaining_reader_keeps_access_during_pending_rekey(self):
        carol_sign, carol_enc = self._make_user("carol")
        carol = carol_sign.public_key().public_bytes_raw()
        self._share("bob", self.bob_sign, self.bob_enc)
        self._share("carol", carol_sign, carol_enc)

        self._lazy_revoke(self.bob_sign)
        info = self.store.info(self.alice, self.object_id)
        self.assertTrue(info["needs_rekey"])
        self.assertEqual([reader["username"] for reader in info["readers"]], ["carol"])
        # Bob is denied immediately; Carol keeps reading the unchanged ciphertext.
        with self.assertRaisesRegex(StoreError, "^Invalid object ID$"):
            self.store.read(self.bob, self.object_id)
        self.assertEqual(self._decrypt_as(carol, carol_enc), (b"v1", "ok"))

    def test_cached_cek_decrypts_old_but_not_new_after_active_revoke(self):
        self._share("bob", self.bob_sign, self.bob_enc)
        record = self.store.read(self.bob, self.object_id)
        old_context = crypto.object_version_context(self.object_id, record["content_version"])
        cached_cek, status = crypto.unwrap_cek(old_context, record["headers"], self.bob_enc)
        self.assertEqual(status, "ok")
        cached_ciphertext = record["ciphertext"]

        self._active_revoke(self.bob_sign, remaining=[])
        # Bob is denied at the server.
        with self.assertRaisesRegex(StoreError, "^Invalid object ID$"):
            self.store.read(self.bob, self.object_id)
        # His cached CEK still decrypts the old ciphertext he kept (a known limit),
        self.assertEqual(
            crypto.decrypt_verify(old_context, cached_ciphertext, cached_cek, self.alice_sign.public_key()),
            (b"v1", "ok"),
        )
        # but the new stored version uses a fresh CEK he cannot unwrap or decrypt.
        owner_record = self.store.read(self.alice, self.object_id)
        new_context = crypto.object_version_context(self.object_id, owner_record["content_version"])
        self.assertIsNone(crypto.unwrap_cek(new_context, owner_record["headers"], self.bob_enc)[0])
        self.assertIsNone(crypto.decrypt_verify(
            new_context, owner_record["ciphertext"], cached_cek, self.alice_sign.public_key()
        )[0])

    def test_replayed_share_is_rejected(self):
        info = self.store.info(self.alice, self.object_id)
        record = self.store.read(self.alice, self.object_id)
        request, _ = self._share_request(info, record, "bob", self.bob_sign, self.bob_enc)
        self.store.share(self.alice, self.object_id, dict(request))

        # Replaying the captured request is stale because the policy version advanced.
        with self.assertRaisesRegex(StoreError, "Stale object revisions"):
            self.store.share(self.alice, self.object_id, dict(request))
        # Even after revoking Bob, the old share cannot be replayed to re-grant him.
        self._active_revoke(self.bob_sign, remaining=[])
        with self.assertRaisesRegex(StoreError, "Stale object revisions"):
            self.store.share(self.alice, self.object_id, dict(request))
        with self.assertRaisesRegex(StoreError, "^Invalid object ID$"):
            self.store.read(self.bob, self.object_id)

    def test_write_committed_first_makes_pending_revoke_stale(self):
        self._share("bob", self.bob_sign, self.bob_enc)
        base_info = self.store.info(self.alice, self.object_id)
        base_record = self.store.read(self.alice, self.object_id)
        revoke_request = self._active_revoke_request(base_info, base_record, self.bob_sign, remaining=[])

        # A content write commits first, re-wrapping for the owner and Bob.
        self._write(b"v2", readers=[self.bob_enc])
        with self.assertRaisesRegex(StoreError, "Stale object revisions"):
            self.store.revoke(self.alice, self.object_id, revoke_request)
        # The revoke did not take effect, so Bob still has access.
        self.assertEqual(
            [reader["username"] for reader in self.store.info(self.alice, self.object_id)["readers"]],
            ["bob"],
        )

    def test_revoke_committed_first_makes_pending_write_stale(self):
        self._share("bob", self.bob_sign, self.bob_enc)
        base_info = self.store.info(self.alice, self.object_id)
        # A write prepared with Bob still in the reader set.
        write_request = self._write_request(base_info, b"v2", readers=[self.bob_enc])

        # An active revoke commits first.
        self._active_revoke(self.bob_sign, remaining=[])
        # The prepared write is stale, so it cannot restore Bob's header.
        with self.assertRaisesRegex(StoreError, "Stale object revisions"):
            self.store.write(self.alice, self.object_id, write_request)
        with self.assertRaisesRegex(StoreError, "^Invalid object ID$"):
            self.store.read(self.bob, self.object_id)

    def test_permission_change_invalidates_prepared_upload(self):
        base_info = self.store.info(self.alice, self.object_id)
        # An upload prepared with the previous reader set (owner only).
        write_request = self._write_request(base_info, b"v2", readers=[])

        # A permission-only change (sharing with Bob) advances the policy version.
        self._share("bob", self.bob_sign, self.bob_enc)
        with self.assertRaisesRegex(StoreError, "Stale object revisions"):
            self.store.write(self.alice, self.object_id, write_request)


if __name__ == "__main__":
    unittest.main()
