#!/bin/sh
# One-line installer for TALON on Linux x86_64.
# Downloads the latest GitHub Release tarball, verifies SHA-256 (when published),
# and installs `talon` into ${TALON_INSTALL_DIR:-$HOME/.local/bin} (no root required).
#
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/alabereche/talon/main/scripts/install.sh | sh
set -eu

REPO="${TALON_REPO:-alabereche/talon}"
VERSION="${TALON_VERSION:-latest}"
INSTALL_DIR="${TALON_INSTALL_DIR:-$HOME/.local/bin}"

OS="$(uname -s)"
ARCH="$(uname -m)"
if [ "$OS" != "Linux" ]; then
    echo "[ERROR] Unsupported OS '$OS'. On Windows, use scripts/install.ps1." >&2
    exit 1
fi
case "$ARCH" in
    x86_64|amd64) ;;
    *)
        echo "[ERROR] Unsupported architecture '$ARCH'. Pre-built binaries target x86_64; build from source with: cargo build --release --bin talon" >&2
        exit 1
        ;;
esac

for tool in curl tar; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "[ERROR] Required command '$tool' not found in PATH." >&2
        exit 1
    fi
done

if [ "$VERSION" = "latest" ]; then
    API_URL="https://api.github.com/repos/${REPO}/releases/latest"
else
    API_URL="https://api.github.com/repos/${REPO}/releases/tags/${VERSION}"
fi

echo "TALON Installer (Linux x86_64)"
echo "  Repository : https://github.com/${REPO}"
echo "  Target dir : ${INSTALL_DIR}"

TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/talon-install.XXXXXX")"
trap 'rm -rf "$TMP_DIR"' EXIT INT TERM

RELEASE_JSON="$TMP_DIR/release.json"
if ! curl -fsSL -H "User-Agent: talon-installer" "$API_URL" -o "$RELEASE_JSON"; then
    echo "[ERROR] Could not fetch release metadata from $API_URL" >&2
    echo "        Build from source instead: git clone https://github.com/${REPO}.git && cd talon && cargo build --release --bin talon" >&2
    exit 1
fi

ASSET_URL="$(grep -oE 'https://[^"]+TALON-[^"]+-linux-x86_64\.tar\.gz' "$RELEASE_JSON" | head -n 1 || true)"
if [ -z "$ASSET_URL" ]; then
    echo "[ERROR] Release does not contain a TALON-*-linux-x86_64.tar.gz asset." >&2
    exit 1
fi
ASSET_NAME="$(basename "$ASSET_URL")"
ARCHIVE_PATH="$TMP_DIR/$ASSET_NAME"

echo "Downloading ${ASSET_NAME}..."
curl -fsSL -H "User-Agent: talon-installer" "$ASSET_URL" -o "$ARCHIVE_PATH"

SUM_URL="$(grep -oE 'https://[^"]+/SHA256SUMS\.txt' "$RELEASE_JSON" | head -n 1 || true)"
if [ -n "$SUM_URL" ] && command -v sha256sum >/dev/null 2>&1; then
    SUM_FILE="$TMP_DIR/SHA256SUMS.txt"
    curl -fsSL -H "User-Agent: talon-installer" "$SUM_URL" -o "$SUM_FILE"
    EXPECTED_LINE="$(grep -F "$ASSET_NAME" "$SUM_FILE" | head -n 1 || true)"
    if [ -n "$EXPECTED_LINE" ]; then
        EXPECTED_HASH="$(printf '%s' "$EXPECTED_LINE" | awk '{print tolower($1)}')"
        ACTUAL_HASH="$(sha256sum "$ARCHIVE_PATH" | awk '{print tolower($1)}')"
        if [ "$ACTUAL_HASH" != "$EXPECTED_HASH" ]; then
            echo "[ERROR] SHA-256 mismatch for ${ASSET_NAME}! Expected ${EXPECTED_HASH}, got ${ACTUAL_HASH}" >&2
            exit 1
        fi
        echo "[OK] SHA-256 verified: ${ACTUAL_HASH}"
    fi
fi

mkdir -p "$TMP_DIR/extracted" "$INSTALL_DIR"
tar -xzf "$ARCHIVE_PATH" -C "$TMP_DIR/extracted"

BIN_SRC="$(find "$TMP_DIR/extracted" -type f -name talon | head -n 1 || true)"
if [ -z "$BIN_SRC" ]; then
    echo "[ERROR] 'talon' binary not found inside ${ASSET_NAME}." >&2
    exit 1
fi

install -m 0755 "$BIN_SRC" "$INSTALL_DIR/talon"
echo "[OK] Installed ${INSTALL_DIR}/talon"

case ":${PATH}:" in
    *":${INSTALL_DIR}:"*) ;;
    *)
        echo "[NOTE] Add ${INSTALL_DIR} to your PATH, e.g.:"
        echo "       export PATH=\"${INSTALL_DIR}:\$PATH\""
        ;;
esac

echo ""
echo "Installation complete. Version:"
"$INSTALL_DIR/talon" version
echo ""
echo "To generate an MCP config snippet, run:"
echo "  ${INSTALL_DIR}/talon init-mcp"
