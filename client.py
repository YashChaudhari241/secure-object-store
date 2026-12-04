# fa26cnt5410 project - client.py

import argparse
import getpass
import hashlib
import json
import os
from pathlib import Path
import secrets
import socket
import ssl
import sys

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

import crypto
from objects import Objects
import utils


def load_config(config_path):
    """Load client configuration."""
    assert isinstance(config_path, str) and len(config_path) > 0, "Config path must be non-empty string"
    if os.path.exists(config_path):
        return utils.read_json(config_path)
    return {}

def save_config(config_path, config):
    """Save client configuration."""
    assert isinstance(config_path, str) and len(config_path) > 0, "Config path must be non-empty string"
    assert isinstance(config, dict), "Config must be dictionary"
    utils.write_json_atomic(config_path, config)

def get_keypair_from_config(config):
    """
    Get or create keypair from config.
    If password in config, use it; otherwise prompt.
    Derives the private keys in memory.
    """
    assert isinstance(config, dict), "Config must be dictionary"

    username = config.get('username')
    if not username :
        username = input("Enter username: ")
        assert isinstance(username , str) and len(username ) > 0, "Username must be non-empty string"
        config['username'] = username 

    password = config.get('password')
    if not password:
        password = getpass.getpass("Enter password: ")
        assert password, "Password must be non-empty string"
    
    # Generate or retrieve salt
    salt = config.get('salt')
    if not salt:
        salt = utils.bytes_to_b64(secrets.token_bytes(16))
        config['salt'] = salt
    else:
        assert isinstance(salt, str), "Salt must be string if present"
    
    # Derive keypair
    signing_key, encryption_key = crypto.get_keypair(username, password, salt)
    return signing_key, encryption_key


def send_command(sock, command_dict, signing_key):
    """
    Send a command dictionary as JSON and receive response.
    Commands always include a fresh authenticator (produced using signing_key).
    """
    assert isinstance(sock, socket.socket), "Socket must be socket object"
    assert isinstance(command_dict, dict), "Command must be dictionary"

    request = {**command_dict, "public_key": signing_key.public_key().public_bytes_raw()}
    command_bytes = utils.serialize_command(request).encode("utf-8")
    request["authenticator"] = crypto.create_authenticator(hashlib.sha256(command_bytes).digest(), signing_key)
    serialized_bytes = utils.serialize_command(request).encode("utf-8")
    try:
        utils.send_message(sock, serialized_bytes)

        response_data = utils.recv_message(sock)
        if response_data is None:
            raise ConnectionError("Server closed without a response")

        return utils.deserialize_command(response_data.decode("utf-8"))
    except (OSError, ValueError) as exc:
        return {'status': 'error', 'message': f'Communication error: {exc}'}
    


def recover_salt(server_ip, server_port, tls_context, username):
    """Fetch an account's salt from the server before any keys exist locally.

    This runs on a second device where the client config has no salt yet. The
    request is unauthenticated because the salt is required to derive the key
    that would authenticate it; salts are not secret.
    """
    with socket.create_connection((server_ip, server_port), timeout=30) as raw_sock:
        with tls_context.wrap_socket(raw_sock, server_hostname=server_ip) as sock:
            payload = utils.serialize_command({"cmd": "get_salt", "username": username}).encode("utf-8")
            utils.send_message(sock, payload)
            response_data = utils.recv_message(sock)
            if response_data is None:
                raise ConnectionError("Server closed without a response")
            response = utils.deserialize_command(response_data.decode("utf-8"))
    if response.get("status") != "ok" or not isinstance(response.get("salt"), str):
        raise ValueError(response.get("message", "Could not recover salt"))
    return response["salt"]


def cmd_signup(sock, config, signing_key, encryption_key):
    request = {
        "cmd": "signup",
        "username": config["username"],
        "encryption_key": encryption_key.public_key().public_bytes_raw(),
        "salt": config["salt"],
    }
    response = send_command(sock, request, signing_key)
    if response.get("status") == "ok":
        config["list_object_id"] = response["list_object_id"]
    return response


def cmd_write(sock, object_id, data, signing_key, encryption_key):
    response = send_command(sock, {"cmd": "info", "object_id": object_id}, signing_key)
    if response.get("status") != "ok":
        return response

    info = response["info"]
    if "write" not in info["permissions"]:
        return {"status": "error", "message": "Invalid object ID"}

    context = crypto.object_version_context(object_id, info["content_version"] + 1)
    ciphertext, cek = crypto.sign_encrypt(context, data, signing_key)
    request = {
        "cmd": "write",
        "object_id": object_id,
        "base_version": info["content_version"],
        "base_policy_version": info["policy_version"],
        "ciphertext": ciphertext,
        "headers": crypto.wrap_cek(context, cek, [encryption_key.public_key()]),
    }
    return send_command(sock, request, signing_key)


def cmd_read(sock, object_id, destination, signing_key, encryption_key):
    response = send_command(sock, {"cmd": "read", "object_id": object_id}, signing_key)
    if response.get("status") != "ok":
        return response
    writer_key = response["writer_key"]
    if writer_key != signing_key.public_key().public_bytes_raw():
        return {"status": "error", "message": "Unexpected writer for an owner-only object"}

    context = crypto.object_version_context(object_id, response["content_version"])
    cek, status = crypto.unwrap_cek(context, response["headers"], encryption_key)
    if cek is None:
        return {"status": "error", "message": f"Key verification failed: {status}"}
    data, status = crypto.decrypt_verify(
        context, response["ciphertext"], cek, Ed25519PublicKey.from_public_bytes(writer_key)
    )
    if data is None:
        return {"status": "error", "message": f"Content verification failed: {status}"}
    utils.write_bytes_atomic(destination, data)
    return {"status": "ok"}


def parse_args(argv):
    parser = argparse.ArgumentParser(description="Secure object store client")
    parser.add_argument("config_file")
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("signup", "new", "list"):
        commands.add_parser(name)
    for name in ("info", "read", "write", "delete"):
        command = commands.add_parser(name)
        command.add_argument("object_id")
        if name in ("read", "write"):
            command.add_argument("file", type=Path)
    args = parser.parse_args(argv)
    if hasattr(args, "object_id") and not Objects.is_valid_id(args.object_id):
        parser.error("Invalid object ID")
    return args


def main(argv=None):
    args = parse_args(argv)
    command = args.command
    try:
        config = load_config(args.config_file)
        server_ip = config.get("server_ip", "127.0.0.1")
        server_port = config.get("server_port", 8282)
        tls_context = ssl.create_default_context(cafile=config.get("tls_ca_file"))

        new_salt = not config.get("salt")
        if new_salt and command != "signup":
            # Cross-device recovery: pull the salt from the server, then save it.
            username = config.get("username") or input("Enter username: ")
            assert isinstance(username, str) and len(username) > 0, "Username must be non-empty string"
            config["username"] = username
            config["salt"] = recover_salt(server_ip, server_port, tls_context, username)
        signing_key, encryption_key = get_keypair_from_config(config)
        # Persist the salt before signup so a lost response cannot strand the account.
        if new_salt:
            save_config(args.config_file, config)

        if command == "write":
            with args.file.open("rb") as source:
                data = source.read(crypto.MAX_FILE_BYTES + 1)
            if len(data) > crypto.MAX_FILE_BYTES:
                raise ValueError(f"File exceeds the {crypto.MAX_FILE_BYTES}-byte limit")

        with socket.create_connection((server_ip, server_port), timeout=30) as raw_sock:
            with tls_context.wrap_socket(raw_sock, server_hostname=server_ip) as sock:
                if command == "signup":
                    response = cmd_signup(sock, config, signing_key, encryption_key)
                elif command == "write":
                    response = cmd_write(sock, args.object_id, data, signing_key, encryption_key)
                elif command == "read":
                    response = cmd_read(sock, args.object_id, args.file, signing_key, encryption_key)
                elif command == "new":
                    request = {"cmd": "new", "list_object_id": config.get("list_object_id")}
                    response = send_command(sock, request, signing_key)
                elif command == "delete":
                    response = send_command(sock, {"cmd": "delete", "object_id": args.object_id}, signing_key)
                else:
                    object_id = config.get("list_object_id") if command == "list" else args.object_id
                    if object_id is None:
                        raise ValueError("Run signup to retrieve your ownership index")
                    response = send_command(sock, {"cmd": command, "object_id": object_id}, signing_key)
        if response.get("status") != "ok":
            raise ValueError(response.get("message", "Unknown error"))

        if command == "signup":
            save_config(args.config_file, config)
            print("signup successful")
        elif command == "new":
            print(response["object_id"])
        elif command == "list":
            for object_id in response["object_ids"]:
                print(object_id)
        elif command == "info":
            print(json.dumps(response["info"], indent=2))
        else:
            print(f"{command} successful")
    except (OSError, ValueError) as exc:
        print(f"{command} failed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
