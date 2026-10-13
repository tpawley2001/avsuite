#!/usr/bin/env bash
#
# Build the Windows installer for AVSuite.
#
# Everything here cross-compiles from Linux: the Go binaries are built with
# GOOS=windows, and the ClamAV and YARA payloads are the official upstream
# Windows builds. No MinGW toolchain is required because nothing uses cgo.
#
# Usage:  ./build/build-windows.sh
#
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
THIRD="$ROOT/third_party"
STAGE="$ROOT/build/stage"
DIST="$ROOT/build/dist"
VERSION="${VERSION:-0.3.0}"
# Release channels for the updater. Without any, avupdate uses its built-in
# channel (this project's GitHub Releases). A private build can list its own
# in the untracked build/update.env; PUBLIC=1 ignores that file, which is how
# the installer attached to GitHub releases is built.
if [ "${PUBLIC:-0}" != 1 ] && [ -f "$ROOT/build/update.env" ]; then
  . "$ROOT/build/update.env"
fi
[ "${PUBLIC:-0}" = 1 ] && UPDATE_CHANNELS=""
UPDATE_CHANNELS="${UPDATE_CHANNELS:-}"
CHANNEL_FLAG=""
[ -n "$UPDATE_CHANNELS" ] && CHANNEL_FLAG="-X main.channels=$UPDATE_CHANNELS"

say() { printf '\n=== %s ===\n' "$*"; }

command -v makensis >/dev/null || { echo "makensis not found" >&2; exit 1; }

say "clean"
rm -rf "$STAGE"
rm -f "$DIST"/AVSuite-*-setup.exe
mkdir -p "$STAGE/third_party/clamav" "$STAGE/third_party/yara" "$STAGE/rules" "$DIST"

say "generating icons"
python3 "$ROOT/tools/make_icon.py" "$ROOT/installer/avsuite.ico"
python3 "$ROOT/tools/make_icon.py" --tray "$ROOT/internal/gui/assets"
cp "$ROOT/installer/avsuite.ico" "$ROOT/internal/gui/assets/avsuite.ico"

say "building Go binaries for windows/amd64"
cd "$ROOT"
# Each exe gets an icon, version info and a manifest via a .syso resource
# object, which go build links automatically. go-winres is pure Go, so this
# stays cgo- and MinGW-free. The GUI is linked as a GUI-subsystem program so
# it never opens a console window.
WINRES="go run github.com/tc-hib/go-winres@v0.3.3"
build_exe() {
  local pkg=$1 desc=$2 manifest=$3 ldextra=$4
  $WINRES simply --arch amd64 --out "cmd/$pkg/rsrc" --manifest "$manifest" \
    --icon "$ROOT/installer/avsuite.ico" --product-name AVSuite \
    --file-description "$desc" --copyright "Copyright (c) 2026 Hillyard Tech" \
    --product-version "$VERSION" --file-version "$VERSION" --original-filename "$pkg.exe"
  CGO_ENABLED=0 GOOS=windows GOARCH=amd64 \
    go build -trimpath -ldflags "-s -w -X main.version=$VERSION $ldextra" \
    -o "$STAGE/$pkg.exe" "./cmd/$pkg"
  rm -f cmd/"$pkg"/rsrc_windows_*.syso
  printf '  %-12s %s\n' "$pkg.exe" "$(du -h "$STAGE/$pkg.exe" | cut -f1)"
}
build_exe avsuite "AVSuite antivirus"          gui "-H windowsgui"
build_exe avscan  "AVSuite command-line scanner" cli ""
build_exe avsetup "AVSuite setup helper"        cli ""
build_exe avupdate "AVSuite updater"           cli "$CHANNEL_FLAG"
cp "$ROOT/installer/avsuite.ico" "$STAGE/avsuite.ico"

say "staging YARA rules"
cp "$ROOT"/rules/*.yar "$STAGE/rules/"

say "staging ClamAV"
CLAM_SRC="$(find "$THIRD/clamav" -maxdepth 1 -type d -name 'clamav-*' | head -1)"
[ -n "$CLAM_SRC" ] || { echo "extracted ClamAV tree not found under $THIRD/clamav" >&2; exit 1; }
# The licence shown by the installer is read from here.
cp "$CLAM_SRC/COPYING.txt" "$ROOT/build/clamav-LICENSE.txt"
# Copy everything except the things that are large and never used at runtime:
# debug symbols, import libraries, C headers and the 9 MB HTML manual.
rsync -a \
  --exclude='*.pdb' --exclude='*.lib' \
  --exclude='include/' --exclude='UserManual/' \
  "$CLAM_SRC"/ "$STAGE/third_party/clamav/"
for exe in clamd.exe clamscan.exe clamdscan.exe freshclam.exe clamconf.exe sigtool.exe clamdtop.exe clamsubmit.exe; do
  [ -f "$STAGE/third_party/clamav/$exe" ] || { echo "missing $exe after staging" >&2; exit 1; }
done

say "staging YARA"
# Upstream ships yara64.exe / yarac64.exe; rename so the config defaults,
# which look for yara.exe / yarac.exe, work unchanged on both architectures.
YARA_SRC="$THIRD/yara"
if [ -f "$YARA_SRC/yara64.exe" ]; then
  cp "$YARA_SRC/yara64.exe" "$STAGE/third_party/yara/yara.exe"
  cp "$YARA_SRC/yarac64.exe" "$STAGE/third_party/yara/yarac.exe"
elif [ -f "$YARA_SRC/yara.exe" ]; then
  cp "$YARA_SRC/yara.exe" "$YARA_SRC/yarac.exe" "$STAGE/third_party/yara/"
else
  echo "no YARA Windows binaries found under $YARA_SRC" >&2
  exit 1
fi

say "staged payload"
du -sh "$STAGE"
find "$STAGE" -type f | wc -l | xargs printf '  %s files\n'

say "running makensis"
makensis -V2 \
  -DVERSION="$VERSION" \
  -DSTAGE="$STAGE" \
  -DOUTDIR="$DIST" \
  "$ROOT/installer/avsuite.nsi"

say "done"
ls -lh "$DIST"
