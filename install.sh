#!/bin/sh
set -eu

# TerraTrack installer.
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/alexno10/TerraTrack/main/install.sh | sh
#   INSTALL_DIR="$HOME/.local/bin" sh install.sh
#   TERRATRACK_REF="v0.1.0" sh install.sh
#   GITHUB_TOKEN="<token>" sh install.sh   # optional auth for private forks or API rate limits

REPO="${TERRATRACK_REPO:-alexno10/TerraTrack}"
REF="${TERRATRACK_REF:-main}"
INSTALL_DIR="${INSTALL_DIR:-/usr/bin}"

if ! command -v go >/dev/null 2>&1; then
    echo "TerraTrack installer: Go 1.24 or later is required to build TerraTrack." >&2
    echo "Install Go from https://go.dev/dl/ and rerun this script." >&2
    exit 1
fi

for tool in curl tar; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "TerraTrack installer: $tool is required." >&2
        exit 1
    fi
done

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir "$work/source"

echo "Downloading TerraTrack ${REF} from ${REPO}..."
archive_url="https://github.com/${REPO}/archive/${REF}.tar.gz"
if [ -n "${GITHUB_TOKEN:-}" ]; then
    archive_url="https://api.github.com/repos/${REPO}/tarball/${REF}"
    curl -fsSL -H "Authorization: Bearer ${GITHUB_TOKEN}" -H "Accept: application/vnd.github+json" "$archive_url" -o "$work/terratrack.tar.gz"
else
    curl -fsSL "$archive_url" -o "$work/terratrack.tar.gz"
fi
tar -xzf "$work/terratrack.tar.gz" -C "$work/source"

set -- "$work/source"/*
if [ "$#" -ne 1 ] || [ ! -f "$1/go.mod" ]; then
    echo "TerraTrack installer: expected one source directory containing go.mod." >&2
    exit 1
fi

echo "Building TerraTrack..."
(
    cd "$1"
    go build -mod=readonly -trimpath -ldflags="-s -w" -o "$work/terratrack" .
)

chmod +x "$work/terratrack"
mkdir -p "$INSTALL_DIR"
if [ -w "$INSTALL_DIR" ]; then
    mv "$work/terratrack" "$INSTALL_DIR/terratrack"
elif command -v sudo >/dev/null 2>&1; then
    sudo mv "$work/terratrack" "$INSTALL_DIR/terratrack"
else
    echo "TerraTrack installer: $INSTALL_DIR is not writable and sudo is unavailable." >&2
    exit 1
fi

echo "TerraTrack installed to ${INSTALL_DIR}/terratrack"
echo "Run: terratrack version"
