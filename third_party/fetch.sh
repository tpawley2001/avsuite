#!/usr/bin/env bash
#
# Fetch and verify the third-party Windows binaries AVSuite vendors.
#
# Downloads the official ClamAV and YARA releases, checks the ClamAV download
# against the Talos release signature (fingerprint pinned below, cross-checked
# against the key published on clamav.net), and strips the debug symbols and
# import libraries that are never used at runtime.
#
set -euo pipefail

THIRD="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/third_party"
mkdir -p "$THIRD"
cd "$THIRD"

CLAMAV_VERSION=1.5.4
CLAMAV_URL="https://github.com/Cisco-Talos/clamav/releases/download/clamav-${CLAMAV_VERSION}/clamav-${CLAMAV_VERSION}.win.x64.zip"
YARA_URL="https://github.com/VirusTotal/yara/releases/download/v4.5.5/yara-4.5.5-2368-win64.zip"
# Talos release signing key, from clamav.net/downloads and the Ubuntu keyserver.
TALOS_FPR="5BADCA2665EF59DCF8A23D8B707F0DB480836771"

say() { printf '\n=== %s ===\n' "$*"; }

if [ -f clamav/clamav-${CLAMAV_VERSION}.win.x64/clamd.exe ] && [ -f yara/yara64.exe ]; then
  echo "third_party is already populated; nothing to do."
  exit 0
fi

say "downloading ClamAV ${CLAMAV_VERSION} (windows x64)"
curl -sSL -o clamav-win-x64.zip "$CLAMAV_URL"
curl -sSL -o clamav-win-x64.zip.sig "${CLAMAV_URL}.sig"

say "verifying the Talos release signature"
GNUPGHOME=$(mktemp -d)
export GNUPGHOME
gpg --batch --keyserver hkps://keyserver.ubuntu.com --recv-keys "$TALOS_FPR" 2>/dev/null
gpg --batch --verify clamav-win-x64.zip.sig clamav-win-x64.zip
unset GNUPGHOME

say "extracting and stripping"
mkdir -p clamav
unzip -q -o clamav-win-x64.zip -d clamav
cd "clamav/clamav-${CLAMAV_VERSION}.win.x64"
find . -iname '*.pdb' -delete
find . -iname '*.lib' -delete
cd "$THIRD"

say "downloading YARA 4.5.5 (windows x64)"
curl -sSL -o yara-win64.zip "$YARA_URL"
mkdir -p yara
unzip -q -o yara-win64.zip -d yara

say "done"
du -sh "$THIRD"
