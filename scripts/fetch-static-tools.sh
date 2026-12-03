#!/usr/bin/env bash
# Helper script for release builds (run on an online Linux amd64 host) to fetch/compress
# static proot and fuse-overlayfs into internal/assets/amd64/ for //go:embed.
set -euo pipefail

OUT_DIR="$(cd "$(dirname "$0")/.." && pwd)/internal/assets/amd64"
mkdir -p "$OUT_DIR"

PROOT_URL="${PROOT_URL:-https://proot.gitlab.io/proot/bin/proot}"
FUSE_OVL_URL="${FUSE_OVL_URL:-https://github.com/containers/fuse-overlayfs/releases/download/v1.14/fuse-overlayfs-x86_64}"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "Downloading static proot..."
curl -fL "$PROOT_URL" -o "$TMP_DIR/proot"
chmod +x "$TMP_DIR/proot"
zstd -19 -f "$TMP_DIR/proot" -o "$OUT_DIR/proot.zst"

echo "Downloading static fuse-overlayfs..."
curl -fL "$FUSE_OVL_URL" -o "$TMP_DIR/fuse-overlayfs"
chmod +x "$TMP_DIR/fuse-overlayfs"
zstd -19 -f "$TMP_DIR/fuse-overlayfs" -o "$OUT_DIR/fuse-overlayfs.zst"

ls -lh "$OUT_DIR"
echo "Done. Build release binary with: GOOS=linux GOARCH=amd64 go build -o apt-local ./cmd/apt-local"
