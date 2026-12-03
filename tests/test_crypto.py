import hashlib
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

import crypto
from objects import Objects
import server
import utils


class CryptoTests(unittest.TestCase):
    def test_ciphertext_and_headers_are_bound_to_object_and_revision(self):
        signer = Ed25519PrivateKey.generate()
        reader = X25519PrivateKey.generate()
        object_id = Objects.new_id()
        context = crypto.object_version_context(object_id, 1)
        ciphertext, cek = crypto.sign_encrypt(context, b"data", signer)
        headers = crypto.wrap_cek(context, cek, [reader.public_key()])
        self.assertEqual(crypto.unwrap_cek(context, headers, reader), (cek, "ok"))
        self.assertIsNone(crypto.unwrap_cek(context, headers, X25519PrivateKey.generate())[0])

        for other_context in (
            crypto.object_version_context(object_id, 2),
            crypto.object_version_context(Objects.new_id(), 1),
        ):
            with self.subTest(context=other_context):
                self.assertIsNone(crypto.unwrap_cek(other_context, headers, reader)[0])
                self.assertIsNone(crypto.decrypt_verify(other_context, ciphertext, cek, signer.public_key())[0])

    def test_tampered_ciphertext_and_unexpected_writer_are_rejected(self):
        signer = Ed25519PrivateKey.generate()
        context = crypto.object_version_context(Objects.new_id(), 1)
        ciphertext, cek = crypto.sign_encrypt(context, b"data", signer)
        modified = ciphertext[:-1] + bytes([ciphertext[-1] ^ 1])
        self.assertEqual(crypto.decrypt_verify(context, modified, cek, signer.public_key()), (None, "invalid tag!"))
        other_signer = Ed25519PrivateKey.generate().public_key()
        self.assertEqual(crypto.decrypt_verify(context, ciphertext, cek, other_signer), (None, "invalid signature!"))

    def test_signed_request_and_persistent_nonce_check(self):
        signer = Ed25519PrivateKey.generate()
        public_key = signer.public_key().public_bytes_raw()
        request = {"cmd": "new", "public_key": public_key}
        digest = hashlib.sha256(utils.serialize_command(request).encode()).digest()
        request["authenticator"] = crypto.create_authenticator(digest, signer)
        command = server.decode_and_verify_command(utils.serialize_command(request).encode())
        self.assertEqual(command, request)

        with TemporaryDirectory() as directory:
            nonce_db = Path(directory) / "nonces.sqlite3"
            server._init_nonce_db(nonce_db)
            server._record_nonce(nonce_db, public_key, command["authenticator"])
            server._init_nonce_db(nonce_db)
            with self.assertRaisesRegex(ValueError, "Duplicate authenticator nonce"):
                server._record_nonce(nonce_db, public_key, command["authenticator"])
