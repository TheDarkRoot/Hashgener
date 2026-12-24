#!/usr/bin/env bash
# Hashgener installer for Linux / Termux.
# Installs dependencies and (optionally) a `hashgener` launcher on PATH.
set -eu

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

# Pick a Python interpreter
PY=""
for c in python3 python; do
    if command -v "$c" >/dev/null 2>&1; then PY="$c"; break; fi
done
if [ -z "$PY" ]; then
    echo "[!] Python 3 not found. Install it first." >&2
    exit 1
fi
echo "[*] Using $($PY --version 2>&1)"

# Install dependencies (tolerate externally-managed environments)
echo "[*] Installing dependencies..."
if ! "$PY" -m pip install --quiet -r "$SCRIPT_DIR/requirements.txt" 2>/dev/null; then
    "$PY" -m pip install --quiet --user -r "$SCRIPT_DIR/requirements.txt" 2>/dev/null \
      || "$PY" -m pip install --quiet --break-system-packages -r "$SCRIPT_DIR/requirements.txt" \
      || echo "[i] Dependency install skipped; Hashgener will auto-install on first run."
fi

# Choose an install location that exists on PATH
if [ -n "${PREFIX:-}" ] && [ -d "${PREFIX}/bin" ]; then
    BIN="${PREFIX}/bin"            # Termux
elif [ -w "/usr/local/bin" ]; then
    BIN="/usr/local/bin"
else
    BIN="$HOME/.local/bin"
    mkdir -p "$BIN"
fi

LAUNCHER="$BIN/hashgener"
cat > "$LAUNCHER" <<EOF
#!/usr/bin/env bash
exec "$PY" "$SCRIPT_DIR/Hashgener.py" "\$@"
EOF
chmod +x "$LAUNCHER"

echo "[+] Installed launcher: $LAUNCHER"
case ":$PATH:" in
    *":$BIN:"*) echo "[+] Done. Run: hashgener --help" ;;
    *) echo "[i] Add $BIN to your PATH, then run: hashgener --help" ;;
esac
