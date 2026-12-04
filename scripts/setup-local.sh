#!/usr/bin/env bash
set -euo pipefail
umask 077

repo_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
if (( $# > 2 )); then
    printf 'Usage: %s [state-directory] [port]\n' "$0" >&2
    exit 2
fi

venv_dir=${OBJECT_STORE_VENV:-"$repo_dir/.venv"}
state_dir=${1:-"$repo_dir/.venv/local-test"}
port=${2:-8282}
if [[ ! $port =~ ^[0-9]{1,5}$ ]] || (( 10#$port < 1 || 10#$port > 65535 )); then
    printf 'Port must be an integer between 1 and 65535.\n' >&2
    exit 2
fi
command -v openssl >/dev/null || { printf 'OpenSSL is required.\n' >&2; exit 1; }

if [[ ! -x "$venv_dir/bin/python" ]]; then
    python3 -m venv "$venv_dir"
fi
python="$venv_dir/bin/python"
"$python" -m pip install -r "$repo_dir/requirements.txt"

mkdir -p "$state_dir"
state_dir=$(cd "$state_dir" && pwd)
if [[ ! -f "$state_dir/server.key" || ! -f "$state_dir/server.crt" ]] ||
   ! openssl x509 -in "$state_dir/server.crt" -noout -checkend 0 >/dev/null 2>&1; then
    cert_dir=$(mktemp -d "$state_dir/.cert.XXXXXXXX")
    trap 'rm -rf "$cert_dir"' EXIT
    cat > "$cert_dir/openssl.cnf" <<'CONF'
[req]
distinguished_name = dn
x509_extensions = tls
prompt = no

[dn]
CN = localhost

[tls]
subjectAltName = DNS:localhost,IP:127.0.0.1
extendedKeyUsage = serverAuth
CONF
    if ! openssl req -x509 -newkey rsa:2048 -nodes -days 30 \
        -config "$cert_dir/openssl.cnf" -keyout "$cert_dir/server.key" \
        -out "$cert_dir/server.crt" >"$cert_dir/openssl.log" 2>&1; then
        cat "$cert_dir/openssl.log" >&2
        exit 1
    fi
    mv "$cert_dir/server.key" "$cert_dir/server.crt" "$state_dir/"
fi

"$python" - "$state_dir" "$port" <<'PY'
import json
from pathlib import Path
import sys

state = Path(sys.argv[1])
port = int(sys.argv[2])
configs = {
    "server.json": {
        "bind_ip": "127.0.0.1",
        "port": port,
        "storage_root": str(state / "data"),
        "tls_certfile": str(state / "server.crt"),
        "tls_keyfile": str(state / "server.key"),
        "max_bytes_per_user": 100 * 1024 * 1024,
    },
    "client.json": {
        "server_ip": "127.0.0.1",
        "server_port": port,
        "tls_ca_file": str(state / "server.crt"),
        "username": "alice",
    },
}
for name, config in configs.items():
    path = state / name
    try:
        with path.open("x") as file:
            json.dump(config, file, indent=2)
            file.write("\n")
    except FileExistsError:
        print(f"Keeping existing config {path}")
PY

printf '\nRun the server in one terminal and sign up in another.\n'
printf '  %q %q %q\n' "$python" "$repo_dir/server.py" "$state_dir/server.json"
printf '  %q %q %q signup\n' "$python" "$repo_dir/client.py" "$state_dir/client.json"
