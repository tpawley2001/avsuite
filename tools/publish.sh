#!/usr/bin/env bash
#
# Build, sign and publish an AVSuite release to the update channel.
#
#   tools/publish.sh 0.3.1 "What changed, one or two sentences"
#
# Installed copies pick it up within their check interval (6 h by default),
# or at once from Settings -> Updates -> Check now. The installer is copied
# into the channel before the signed manifest is replaced, so a client never
# sees a manifest for a file that is not there yet.
#
# Then the same version is built again as the public installer (PUBLIC=1: its
# only update channel is GitHub Releases, so no private addresses are baked
# in), signed, and attached to a GitHub release v<version> together with its
# manifest. Set GITHUB_RELEASE=0 to skip that; a staging publish
# (AVSUITE_CHANNEL set) skips it by default.
#
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# build/update.env (untracked) may set AVSUITE_RELEASE_KEY and the channels.
[ -f "$ROOT/build/update.env" ] && . "$ROOT/build/update.env"
CHANNEL="${AVSUITE_CHANNEL:-/var/www/html/avsuite}"
KEY="${AVSUITE_RELEASE_KEY:-}"
if [ -n "${AVSUITE_CHANNEL:-}" ]; then GITHUB_RELEASE="${GITHUB_RELEASE:-0}"; fi
GITHUB_RELEASE="${GITHUB_RELEASE:-1}"

[ $# -ge 1 ] || { echo "usage: $0 <version> [notes]" >&2; exit 2; }
VERSION=$1
NOTES=${2:-}
[[ $VERSION =~ ^[0-9]+(\.[0-9]+){1,3}$ ]] || { echo "bad version $VERSION" >&2; exit 2; }
[ -n "$KEY" ] && [ -f "$KEY" ] || { echo "release key not found; set AVSUITE_RELEASE_KEY" >&2; exit 1; }

if [ -f "$CHANNEL/manifest.json" ]; then
  CUR=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["version"])' "$CHANNEL/manifest.json")
  if [ "$(printf '%s\n%s\n' "$CUR" "$VERSION" | sort -V | tail -1)" != "$VERSION" ] || [ "$CUR" = "$VERSION" ]; then
    echo "$VERSION is not newer than the published $CUR; installed copies would ignore it" >&2
    exit 1
  fi
fi

cd "$ROOT"
if [ "$GITHUB_RELEASE" = 1 ]; then
  command -v gh >/dev/null || { echo "gh not found (or set GITHUB_RELEASE=0)" >&2; exit 1; }
  [ -z "$(git status --porcelain)" ] || { echo "commit first: a GitHub release is tagged from HEAD" >&2; exit 1; }
fi
go test ./...
VERSION="$VERSION" ./build/build-windows.sh
go run ./tools/avsign release -key "$KEY" -version "$VERSION" -notes "$NOTES" \
  -out "$CHANNEL" "build/dist/AVSuite-$VERSION-setup.exe"

# Keep the current installer and the one before it, so a client that read the
# previous manifest a moment ago can still finish its download.
ls -1t "$CHANNEL"/AVSuite-*-setup.exe 2>/dev/null | tail -n +3 | xargs -r rm -f
ls -l "$CHANNEL"

if [ "$GITHUB_RELEASE" = 1 ]; then
  GH_DIR=$(mktemp -d)
  trap 'rm -rf "$GH_DIR"' EXIT
  PUBLIC=1 VERSION="$VERSION" ./build/build-windows.sh
  go run ./tools/avsign release -key "$KEY" -version "$VERSION" -notes "$NOTES" \
    -out "$GH_DIR" "build/dist/AVSuite-$VERSION-setup.exe"
  CLAMAV_VERSION=$(sed -n 's/^CLAMAV_VERSION=//p' third_party/fetch.sh)
  git push origin HEAD
  git tag -a "v$VERSION" -m "AVSuite $VERSION"
  git push origin "v$VERSION"
  gh release create "v$VERSION" --verify-tag --title "AVSuite $VERSION" --notes "$NOTES

**Install:** download \`AVSuite-$VERSION-setup.exe\` below and run it as administrator (SmartScreen: More info → Run anyway; the installer is not code-signed). Installed copies update themselves from this page's \`manifest.json\`, which is signed with the AVSuite release key.

Bundles unmodified [ClamAV $CLAMAV_VERSION](https://github.com/Cisco-Talos/clamav/releases/tag/clamav-$CLAMAV_VERSION) (GPL-2.0, source at that link) and [YARA](https://github.com/VirusTotal/yara) (BSD-3-Clause)." \
    "$GH_DIR"/AVSuite-"$VERSION"-setup.exe "$GH_DIR"/manifest.json "$GH_DIR"/manifest.json.sig
fi
