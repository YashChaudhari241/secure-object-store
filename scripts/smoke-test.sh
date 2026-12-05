#!/usr/bin/env bash
set -euo pipefail
umask 077

repo_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
state_dir=$(mktemp -d "${TMPDIR:-/tmp}/secure-object-store.XXXXXXXX")
python="${OBJECT_STORE_VENV:-"$repo_dir/.venv"}/bin/python"
server_pid=

cleanup() {
    status=$?
    if [[ -n $server_pid ]]; then
        kill "$server_pid" 2>/dev/null || true
        wait "$server_pid" 2>/dev/null || true
    fi
    if (( status != 0 )) && [[ -f "$state_dir/server.log" ]]; then
        cat "$state_dir/server.log" >&2
    fi
    rm -rf "$state_dir"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

printf 'Preparing test files and TLS.\n'
port=$(python3 - <<'PY'
import socket

with socket.socket() as sock:
    sock.bind(("127.0.0.1", 0))
    print(sock.getsockname()[1])
PY
)
"$repo_dir/scripts/setup-local.sh" "$state_dir" "$port" > "$state_dir/setup.log" ||
    { cat "$state_dir/setup.log" >&2; exit 1; }

"$python" - "$state_dir" <<'PY'
import json
from pathlib import Path
import secrets
import sys

state = Path(sys.argv[1])
alice = state / "client.json"
config = json.loads(alice.read_text())
alice.write_text(json.dumps({**config, "password": secrets.token_urlsafe(24)}))
(state / "bob.json").write_text(json.dumps({
    **config, "username": "bob", "password": secrets.token_urlsafe(24),
}))
(state / "input.bin").write_bytes(bytes(range(256)))
PY

printf 'Starting the TLS server.\n'
"$python" -u "$repo_dir/server.py" "$state_dir/server.json" >"$state_dir/server.log" 2>&1 &
server_pid=$!
"$python" - "$state_dir/server.crt" "$port" <<'PY'
import socket
import ssl
import sys
import time

context = ssl.create_default_context(cafile=sys.argv[1])
address = ("127.0.0.1", int(sys.argv[2]))
deadline = time.monotonic() + 10
while True:
    try:
        with socket.create_connection(address, timeout=1) as sock:
            with context.wrap_socket(sock, server_hostname=address[0]):
                break
    except ConnectionRefusedError:
        if time.monotonic() >= deadline:
            raise SystemExit("Local server did not start within 10 seconds")
        time.sleep(0.1)
PY

alice() { "$python" "$repo_dir/client.py" "$state_dir/client.json" "$@"; }
bob() { "$python" "$repo_dir/client.py" "$state_dir/bob.json" "$@"; }

printf '\nSigning up Alice and Bob.\n'
alice signup >/dev/null
bob signup >/dev/null
printf 'Alice uploads a binary file.\n'
object_id=$(alice new)
alice write "$object_id" "$state_dir/input.bin"
alice list | grep -Fx "$object_id" >/dev/null
alice info "$object_id"
alice read "$object_id" "$state_dir/output.bin"
cmp "$state_dir/input.bin" "$state_dir/output.bin"
printf 'Alice downloaded matching bytes.\n'

if bob read "$object_id" "$state_dir/bob-output.bin" >"$state_dir/bob.log" 2>&1; then
    printf 'A non-owner unexpectedly downloaded the object.\n' >&2
    exit 1
fi
grep -Fx 'read failed: Invalid object ID' "$state_dir/bob.log" >/dev/null
test ! -e "$state_dir/bob-output.bin"
printf 'Bob was denied before sharing.\n'

printf 'Checking an empty file.\n'
: >"$state_dir/empty.bin"
alice write "$object_id" "$state_dir/empty.bin"
alice read "$object_id" "$state_dir/output.bin"
cmp "$state_dir/empty.bin" "$state_dir/output.bin"

# Sharing and revocation: Alice shares a second object with Bob, who can read it
# until Alice revokes him, after which the server denies him.
printf '\nAlice shares a second file with Bob.\n'
shared_id=$(alice new)
alice write "$shared_id" "$state_dir/input.bin"
alice share "$shared_id" bob
alice info "$shared_id" | grep -F '"username": "bob"' >/dev/null
bob list --shared | grep -Fx "$shared_id" >/dev/null
bob read "$shared_id" "$state_dir/bob-shared.bin"
cmp "$state_dir/input.bin" "$state_dir/bob-shared.bin"
printf 'Bob downloaded matching bytes.\n'

printf 'Alice revokes Bob and re-encrypts the file.\n'
alice revoke "$shared_id" bob
if bob read "$shared_id" "$state_dir/bob-revoked.bin" >"$state_dir/revoked.log" 2>&1; then
    printf 'A revoked reader unexpectedly downloaded the object.\n' >&2
    exit 1
fi
grep -Fx 'read failed: Invalid object ID' "$state_dir/revoked.log" >/dev/null
test ! -e "$state_dir/bob-revoked.bin"
printf 'Bob was denied after revocation.\n'
# Alice can still read the re-encrypted content.
alice read "$shared_id" "$state_dir/output.bin"
cmp "$state_dir/input.bin" "$state_dir/output.bin"
printf 'Alice can still read the file.\n'

# Cross-device setup: a config with no salt and no cached ownership index
# recovers both from the server, then lists Alice's objects.
printf '\nChecking sign-in from a fresh client.\n'
"$python" - "$state_dir" <<'PY'
import json
from pathlib import Path
import sys

state = Path(sys.argv[1])
config = json.loads((state / "client.json").read_text())
config.pop("salt", None)
config.pop("list_object_id", None)
(state / "alice2.json").write_text(json.dumps(config))
PY
alice2() { "$python" "$repo_dir/client.py" "$state_dir/alice2.json" "$@"; }
alice2 list | grep -Fx "$object_id" >/dev/null

# Owner-only delete removes the object for every client.
printf 'Alice deletes the first file.\n'
alice delete "$object_id"
if alice2 info "$object_id" >"$state_dir/deleted.log" 2>&1; then
    printf 'A deleted object is still accessible.\n' >&2
    exit 1
fi
grep -Fx 'info failed: Invalid object ID' "$state_dir/deleted.log" >/dev/null
alice2 list | grep -Fx "$object_id" && { printf 'Deleted object still listed.\n' >&2; exit 1; } || true

printf 'TLS smoke test passed for round trips, owner-only access, sharing, revocation, salt recovery, and delete.\n'
