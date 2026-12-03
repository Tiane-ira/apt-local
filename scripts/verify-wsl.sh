#!/usr/bin/env bash
# End-to-end verification script for apt-local inside WSL2 Debian (linux/amd64).
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BIN="$REPO_ROOT/apt-local"

if [ ! -x "$BIN" ]; then
  echo "ERROR: $BIN not found or not executable. Build it first with: GOOS=linux GOARCH=amd64 go build -o apt-local ./cmd/apt-local"
  exit 1
fi

for cmd in dpkg-deb gzip sha256sum; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "ERROR: missing required test tool: $cmd"
    exit 1
  fi
done

WORK="$(mktemp -d /tmp/apt-local-wsl-verify.XXXXXX)"
trap 'rm -rf "$WORK"' EXIT

export APT_LOCAL_CONFIG_DIR="$WORK/xdg/config"
export APT_LOCAL_CACHE_DIR="$WORK/xdg/cache"
export APT_LOCAL_DATA_DIR="$WORK/xdg/data"
export APT_LOCAL_STATE_DIR="$WORK/xdg/state"
export APT_LOCAL_HOST_XDG_DATA_HOME="$WORK/host-xdg"
export HOME="$WORK/home"
mkdir -p "$HOME"

echo "=== 1. Doctor & Kernel Capability Probe ==="
"$BIN" doctor

echo "=== 2. Build Real Test .deb Packages via dpkg-deb ==="
PKG_DIR="$WORK/pkgs"
mkdir -p "$PKG_DIR"

# 2a. Dependency library package: libwslhello
LIB_STAGE="$WORK/build-lib"
mkdir -p "$LIB_STAGE/DEBIAN" "$LIB_STAGE/usr/share/wslhello"
cat >"$LIB_STAGE/DEBIAN/control" <<'EOF'
Package: libwslhello
Version: 1.0-1
Architecture: amd64
Maintainer: test <test@example.local>
Description: Test shared data library for apt-local WSL verification
EOF
echo "HELLO_FROM_LIB=1.0" >"$LIB_STAGE/usr/share/wslhello/config.env"
dpkg-deb --build "$LIB_STAGE" "$PKG_DIR/libwslhello_1.0-1_amd64.deb" >/dev/null

# 2b. App v1 package with preinst/postinst/prerm/postrm + conffile + systemd service + .desktop + CLI binary
APP1_STAGE="$WORK/build-app1"
mkdir -p "$APP1_STAGE/DEBIAN" \
  "$APP1_STAGE/usr/bin" \
  "$APP1_STAGE/etc/wslhello" \
  "$APP1_STAGE/lib/systemd/system" \
  "$APP1_STAGE/usr/share/applications" \
  "$APP1_STAGE/usr/share/pixmaps"

cat >"$APP1_STAGE/DEBIAN/control" <<'EOF'
Package: wslhello
Version: 1.0-1
Architecture: amd64
Depends: libwslhello (>= 1.0)
Maintainer: test <test@example.local>
Description: End-to-end test app with CLI, postinst, daemon service, and desktop entry
EOF

cat >"$APP1_STAGE/DEBIAN/conffiles" <<'EOF'
/etc/wslhello/app.conf
EOF

cat >"$APP1_STAGE/DEBIAN/preinst" <<'EOF'
#!/bin/sh
set -e
mkdir -p /var/lib/wslhello
echo "preinst:$1" >> /var/lib/wslhello/lifecycle.log
EOF
chmod 0755 "$APP1_STAGE/DEBIAN/preinst"

cat >"$APP1_STAGE/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e
# Exercise maintainer rootless shims (systemctl, chown, adduser)
chown nobody:nogroup /var/lib/wslhello || true
systemctl enable wslhello.service
echo "postinst:$1:$2" >> /var/lib/wslhello/lifecycle.log
EOF
chmod 0755 "$APP1_STAGE/DEBIAN/postinst"

cat >"$APP1_STAGE/DEBIAN/prerm" <<'EOF'
#!/bin/sh
set -e
echo "prerm:$1" >> /var/lib/wslhello/lifecycle.log
EOF
chmod 0755 "$APP1_STAGE/DEBIAN/prerm"

cat >"$APP1_STAGE/DEBIAN/postrm" <<'EOF'
#!/bin/sh
set -e
echo "postrm:$1" >> /var/lib/wslhello/lifecycle.log
EOF
chmod 0755 "$APP1_STAGE/DEBIAN/postrm"

cat >"$APP1_STAGE/usr/bin/wslhello" <<'EOF'
#!/bin/sh
. /usr/share/wslhello/config.env
CONF=$(cat /etc/wslhello/app.conf)
echo "wslhello v1 ($HELLO_FROM_LIB) conf=$CONF uid=$(id -u)"
EOF
chmod 0755 "$APP1_STAGE/usr/bin/wslhello"

cat >"$APP1_STAGE/usr/bin/wslhello-daemon" <<'EOF'
#!/bin/sh
echo "daemon started pid=$$"
trap 'echo "daemon stopping"; exit 0' TERM INT
while true; do
  sleep 1
done
EOF
chmod 0755 "$APP1_STAGE/usr/bin/wslhello-daemon"

cat >"$APP1_STAGE/etc/wslhello/app.conf" <<'EOF'
mode=default-v1
EOF

cat >"$APP1_STAGE/lib/systemd/system/wslhello.service" <<'EOF'
[Unit]
Description=WSL Hello Test Daemon

[Service]
ExecStart=/usr/bin/wslhello-daemon
Restart=on-failure
EOF

cat >"$APP1_STAGE/usr/share/applications/wslhello.desktop" <<'EOF'
[Desktop Entry]
Name=WSL Hello
TryExec=/usr/bin/wslhello
Exec=/usr/bin/wslhello %U
Icon=/usr/share/pixmaps/wslhello.png
Type=Application
EOF
printf 'PNG_DUMMY' >"$APP1_STAGE/usr/share/pixmaps/wslhello.png"

dpkg-deb --build "$APP1_STAGE" "$PKG_DIR/wslhello_1.0-1_amd64.deb" >/dev/null

# 2c. App v2 for upgrade testing
APP2_STAGE="$WORK/build-app2"
cp -a "$APP1_STAGE" "$APP2_STAGE"
sed -i 's/Version: 1.0-1/Version: 2.0-1/' "$APP2_STAGE/DEBIAN/control"
sed -i 's/wslhello v1/wslhello v2/' "$APP2_STAGE/usr/bin/wslhello"
cat >"$APP2_STAGE/etc/wslhello/app.conf" <<'EOF'
mode=default-v2
EOF
dpkg-deb --build "$APP2_STAGE" "$PKG_DIR/wslhello_2.0-1_amd64.deb" >/dev/null

echo "=== 3. Install Local .debs & Verify UserNS Execution + Maintainer Scripts + Shim ==="
"$BIN" install "$PKG_DIR/wslhello_1.0-1_amd64.deb" "$PKG_DIR/libwslhello_1.0-1_amd64.deb"

OUT_RUN="$("$BIN" run wslhello)"
echo "run output: $OUT_RUN"
echo "$OUT_RUN" | grep -q "wslhello v1 (1.0) conf=mode=default-v1 uid=0"

OUT_SHIM="$(PATH="$APT_LOCAL_DATA_DIR/bin:$PATH" wslhello)"
echo "shim output: $OUT_SHIM"
echo "$OUT_SHIM" | grep -q "wslhello v1"

LIFECYCLE_FILE="$APT_LOCAL_DATA_DIR/envs/default/rootfs/var/lib/wslhello/lifecycle.log"
cat "$LIFECYCLE_FILE"
grep -q "preinst:install" "$LIFECYCLE_FILE"
grep -q "postinst:configure" "$LIFECYCLE_FILE"

echo "=== 4. Verify Daemon Service Start / Status / Logs / Stop ==="
"$BIN" service list | grep -q "wslhello"
"$BIN" service start wslhello
sleep 1
"$BIN" service list | grep -q "running"
"$BIN" service logs wslhello | grep -q "daemon started"
"$BIN" service stop wslhello
"$BIN" service list | grep -q "stopped"

echo "=== 5. Verify Desktop .desktop Export ==="
DESK_PATH="$("$BIN" desktop list)"
echo "exported desktop: $DESK_PATH"
grep -q "run --env default --gui -- /usr/bin/wslhello" "$DESK_PATH"

echo "=== 6. Verify Conffile Preservation on Upgrade ==="
CONF_FILE="$APT_LOCAL_DATA_DIR/envs/default/rootfs/etc/wslhello/app.conf"
echo "mode=user-customized" >"$CONF_FILE"
"$BIN" install "$PKG_DIR/wslhello_2.0-1_amd64.deb"
OUT_V2="$("$BIN" run wslhello)"
echo "v2 run output: $OUT_V2"
echo "$OUT_V2" | grep -q "wslhello v2 (1.0) conf=mode=user-customized"
grep -q "mode=default-v2" "${CONF_FILE}.dpkg-dist"

echo "=== 7. Verify Air-Gapped Snapshot + Local APT Repo Bundle Pack / Inspect / Install ==="
"$BIN" env create clean-test --mode host-aware
SNAP_FILE="$WORK/host.snap"
"$BIN" snapshot export "$SNAP_FILE" --env clean-test

# Build a miniature local file:// APT repository using standard Debian tools
APT_REPO="$WORK/apt-repo"
mkdir -p "$APT_REPO/dists/bookworm/main/binary-amd64" "$APT_REPO/pool"
cp "$PKG_DIR/libwslhello_1.0-1_amd64.deb" "$APT_REPO/pool/"
cp "$PKG_DIR/wslhello_2.0-1_amd64.deb" "$APT_REPO/pool/"

LIB_DEB="$APT_REPO/pool/libwslhello_1.0-1_amd64.deb"
APP_DEB="$APT_REPO/pool/wslhello_2.0-1_amd64.deb"
LIB_SHA="$(sha256sum "$LIB_DEB" | awk '{print $1}')"
APP_SHA="$(sha256sum "$APP_DEB" | awk '{print $1}')"
LIB_SZ="$(stat -c%s "$LIB_DEB")"
APP_SZ="$(stat -c%s "$APP_DEB")"

PKG_GZ="$APT_REPO/dists/bookworm/main/binary-amd64/Packages.gz"
{
  cat <<EOF
Package: libwslhello
Version: 1.0-1
Architecture: amd64
Filename: pool/libwslhello_1.0-1_amd64.deb
Size: $LIB_SZ
SHA256: $LIB_SHA

Package: wslhello
Version: 2.0-1
Architecture: amd64
Depends: libwslhello (>= 1.0)
Filename: pool/wslhello_2.0-1_amd64.deb
Size: $APP_SZ
SHA256: $APP_SHA

EOF
} | gzip -c >"$PKG_GZ"

GZ_SHA="$(sha256sum "$PKG_GZ" | awk '{print $1}')"
GZ_SZ="$(stat -c%s "$PKG_GZ")"
cat >"$APT_REPO/dists/bookworm/Release" <<EOF
Suite: bookworm
SHA256:
 $GZ_SHA $GZ_SZ main/binary-amd64/Packages.gz
EOF

BUNDLE_FILE="$WORK/wslhello.bundle.tar.zst"
"$BIN" bundle pack wslhello \
  --source "deb [trusted=yes] file://$APT_REPO bookworm main" \
  --allow-unsigned \
  --against "$SNAP_FILE" \
  -o "$BUNDLE_FILE"
"$BIN" bundle inspect "$BUNDLE_FILE"

# Install bundle into clean-test environment to prove full offline install + autoremove tracking
"$BIN" bundle install "$BUNDLE_FILE" --env clean-test
"$BIN" run --env clean-test wslhello | grep -q "wslhello v2"
"$BIN" purge --env clean-test wslhello
"$BIN" autoremove --env clean-test --purge | grep -q "Purged libwslhello"

echo "=== 8. Verify Remove (Preserves Conffile) & Purge (Cleans Everything) ==="
"$BIN" remove wslhello
test -f "$CONF_FILE"
"$BIN" purge wslhello
test ! -f "$CONF_FILE"
test ! -f "$DESK_PATH"

echo "=== ALL WSL END-TO-END VERIFICATION CHECKS PASSED ==="
