# fa26cnt5410 project - server.py

from contextlib import closing
import hashlib
import logging
import os
import socket
import sqlite3
import ssl
import threading
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

import crypto
from objects import Objects
from storage import ObjectStore, StoreError
import utils


# Fixed thread pool size
THREAD_POOL_SIZE = 10
CONNECTION_TIMEOUT = 15


def handle_client(conn, addr, store, nonce_db):
    """Handle a single client connection."""
    try:
        while True:
            deadline = time.monotonic() + CONNECTION_TIMEOUT
            data = utils.recv_message(conn, deadline=deadline)
            if data is None:
                break

            try:
                probe = utils.deserialize_command(data.decode("utf-8"))
                if probe.get("cmd") == "get_salt":
                    response = dispatch_unauthenticated(probe, store)
                else:
                    command = decode_and_verify_command(data)
                    _record_nonce(nonce_db, command["public_key"], command["authenticator"])
                    response = dispatch(command, store)
            except ValueError as exc:
                response = {"status": "error", "message": str(exc)}
            except Exception:
                logging.exception("Request failed for %s", addr)
                response = {"status": "error", "message": "Server could not process the request"}

            response_bytes = utils.serialize_command(response).encode("utf-8")
            if len(response_bytes) > utils.MAX_MESSAGE_BYTES:
                response_bytes = b'{"status":"error","message":"Response exceeds the frame limit"}'
            conn.settimeout(CONNECTION_TIMEOUT)
            utils.send_message(conn, response_bytes)
    except TimeoutError:
        pass
    except (OSError, ValueError) as exc:
        print(f"Error handling client {addr}: {exc}")
    finally:
        conn.close()


def dispatch(command, store):
    caller = command["public_key"]
    action = command.get("cmd")
    object_id = command.get("object_id")

    if action == "signup":
        username = command.get("username")
        list_id = store.signup(username, caller, command.get("encryption_key"), command.get("salt"))
        return {"status": "ok", "username": username, "list_object_id": list_id}
    if action == "new":
        list_id = command.get("list_object_id")
        if list_id is not None and not Objects.is_valid_id(list_id):
            raise StoreError("Invalid object ID")
        return {"status": "ok", "object_id": store.new(caller, list_id)}
    if action == "recipient_key":
        return {"status": "ok", "recipient": store.recipient_key(caller, command.get("username"))}
    if action == "index":
        return {"status": "ok", "list_object_id": store.owner_index(caller)}
    if action == "list_shared":
        return {"status": "ok", "object_ids": store.list_shared(caller)}
    if action not in ("info", "list", "read", "write", "delete", "share", "revoke"):
        raise StoreError("Unsupported command")
    if not Objects.is_valid_id(object_id):
        raise StoreError("Invalid object ID")
    if action == "list":
        return {"status": "ok", "object_ids": store.list_objects(caller, object_id)}
    if action == "info":
        return {"status": "ok", "info": store.info(caller, object_id)}
    if action == "read":
        return {"status": "ok", **store.read(caller, object_id)}
    if action == "delete":
        store.delete(caller, object_id)
        return {"status": "ok"}
    if action == "share":
        return {"status": "ok", **store.share(caller, object_id, command)}
    if action == "revoke":
        return {"status": "ok", **store.revoke(caller, object_id, command)}
    return {"status": "ok", "content_version": store.write(caller, object_id, command)}


def dispatch_unauthenticated(command, store):
    """Handle the few requests a client issues before it can derive its keys."""
    if command.get("cmd") == "get_salt":
        return {"status": "ok", "salt": store.get_salt(command.get("username"))}
    raise ValueError("Unsupported command")


def decode_and_verify_command(data):
    command = utils.deserialize_command(data.decode("utf-8"))

    # Exclude authenticator when reproducing the command hash.
    authenticator = command.get('authenticator')
    if not isinstance(authenticator, dict):
        raise ValueError("Missing or invalid authenticator")

    del command['authenticator'] # remove it so we can compute the hash

    public_key_bytes = command.get("public_key")
    if not isinstance(public_key_bytes, bytes) or len(public_key_bytes) != 32:
        raise ValueError("Invalid public key")

    command_bytes = utils.serialize_command(command).encode("utf-8")
    command_hash = hashlib.sha256(command_bytes).digest()

    public_key = Ed25519PublicKey.from_public_bytes(public_key_bytes)

    if not crypto.verify_authenticator(command_hash, authenticator, public_key):
        raise ValueError("Invalid authenticator")

    # Preserve metadata for the server's replay check.
    command["authenticator"] = authenticator
    return command


def _init_nonce_db(nonce_db):
    with closing(sqlite3.connect(nonce_db)) as db, db:
        db.execute("""
            CREATE TABLE IF NOT EXISTS request_nonces (
                public_key BLOB NOT NULL,
                nonce BLOB NOT NULL,
                expires_at INTEGER NOT NULL,
                PRIMARY KEY (public_key, nonce)
            )
        """)
        db.execute("CREATE INDEX IF NOT EXISTS nonce_expiry ON request_nonces (expires_at)")


def _record_nonce(nonce_db, public_key, authenticator):
    timestamp = authenticator["timestamp"]
    window = crypto.MAX_TIMESTAMP_GAP_AUTHENTICATOR
    with closing(sqlite3.connect(nonce_db)) as db, db:
        db.execute("BEGIN IMMEDIATE")
        now = int(time.time())
        if abs(now - timestamp) > window:
            raise ValueError("Authenticator timestamp outside validity window")

        # Keep the nonce through the last second the signed timestamp is valid.
        db.execute("DELETE FROM request_nonces WHERE expires_at < ?", (now,))
        result = db.execute("""
            INSERT INTO request_nonces (public_key, nonce, expires_at) VALUES (?, ?, ?)
            ON CONFLICT (public_key, nonce) DO NOTHING
        """, (public_key, authenticator["nonce"], timestamp + window))
        if result.rowcount == 0:
            raise ValueError("Duplicate authenticator nonce")


def main(config_path):
    """Main server entry point."""
    assert isinstance(config_path, str) and len(config_path) > 0, "Config path must be non-empty string"
    assert os.path.exists(config_path), f"Config file not found: {config_path}"
    config = utils.read_json(config_path)
    assert 'storage_root' in config, "Config must contain storage_root"
    assert 'bind_ip' in config, "Config must contain bind_ip"
    assert 'port' in config, "Config must contain port"
    storage_root = config['storage_root']
    bind_ip = config['bind_ip']
    port = config['port']
    assert isinstance(storage_root, str) and len(storage_root) > 0, "Storage root must be non-empty string"
    assert isinstance(bind_ip, str) and len(bind_ip) > 0, "Bind IP must be non-empty string"
    assert isinstance(port, int) and 0 < port < 65536, "Port must be valid integer"

    quota_bytes = config.get("max_bytes_per_user")
    assert quota_bytes is None or (isinstance(quota_bytes, int) and quota_bytes > 0), \
        "max_bytes_per_user must be a positive integer when set"

    tls_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls_context.load_cert_chain(config["tls_certfile"], config["tls_keyfile"])
    
    store = ObjectStore(storage_root, quota_bytes=quota_bytes)
    nonce_db = os.path.join(storage_root, "request_nonces.sqlite3")
    _init_nonce_db(nonce_db)
    slots = threading.BoundedSemaphore(THREAD_POOL_SIZE)

    def serve_connection(conn, addr):
        try:
            with conn:
                conn.settimeout(CONNECTION_TIMEOUT)
                with tls_context.wrap_socket(conn, server_side=True) as secure_conn:
                    handle_client(secure_conn, addr, store, nonce_db)
        except (OSError, ValueError) as e:
            print(f"TLS handshake failed for {addr}: {e}")
        finally:
            slots.release()
    
    # Create socket and listen
    server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server_socket.bind((bind_ip, port))
    server_socket.listen(5)
    print(f"Server listening on {bind_ip}:{port}")
    
    try:
        while True:
            slots.acquire()
            conn, addr = server_socket.accept()
            print(f"Connection from {addr}")
            client_thread = threading.Thread(
                target=serve_connection,
                args=(conn, addr),
                daemon=True
            )
            try:
                client_thread.start()
            except RuntimeError:
                conn.close()
                slots.release()
                raise
            
    except KeyboardInterrupt:
        print("Shutting down server...")
    finally:
        server_socket.close()

if __name__ == '__main__':
    import sys
    assert len(sys.argv) == 2, "Usage: python server.py <config_file>"
    main(sys.argv[1])
