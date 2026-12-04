# Secure object store

## Local setup and tests

From the repository root, run:

```sh
./scripts/setup-local.sh
./scripts/smoke-test.sh
.venv/bin/python -m unittest discover -s tests -v
```

Setup requires Python 3 and OpenSSL. It creates `.venv` and writes a
self-signed localhost certificate and matching configs under
`.venv/local-test`. Follow the two commands it prints to start the
server and sign up interactively. Setup keeps existing configs, including
account salts. Use `./scripts/setup-local.sh <state-directory> <port>` for
a separate instance. The default port is 8282.

The smoke test starts its own TLS server on an available loopback port
with temporary data. It checks binary and empty file round trips and
denial for a second account, then shuts down the server and removes its
temporary data.

## Manual CLI workflow

Install the dependency with `python -m pip install -r requirements.txt`.
Start the server with `python server.py server.json`. The server config
requires `bind_ip`, `port`, `storage_root`, `tls_certfile`, and `tls_keyfile`.
The client config uses `server_ip`, `server_port`, and `username`. Set
`tls_ca_file` if the server certificate needs a private CA. The configured
server address must match the certificate.

```sh
python client.py client.json signup
object_id=$(python client.py client.json new)
python client.py client.json write "$object_id" ./input.bin
python client.py client.json list
python client.py client.json info "$object_id"
python client.py client.json read "$object_id" ./output.bin
python client.py client.json delete "$object_id"
```

`new` reserves an object ID. The first `write` uploads its contents, which
can be empty. The client verifies downloaded content before replacing the
destination file. `delete` is owner-only and removes the object and its
write history.

Set `max_bytes_per_user` in the server config to cap each owner's total
stored ciphertext. Signup records the account's PBKDF2 salt on the server,
so a client on a second machine with the same `username` and `password` but
no local `salt` recovers it automatically on the next command.

The server imports legacy accounts, ownership index IDs, and empty object
records into `object_store.sqlite3` on first startup. Keep using the same
client config and password, and run `signup` again to register the account's
encryption key. The server reads and writes the SQLite database after import.
