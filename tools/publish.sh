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
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# build/update.env (untracked) may set AVSUITE_RELEASE_KEY and the channels.
[ -f "$ROOT/build/update.env" ] && . "$ROOT/build/update.env"
CHANNEL="${AVSUITE_CHANNEL:-/var/www/html/avsuite}"
KEY="${AVSUITE_RELEASE_KEY:-}"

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
go test ./...
VERSION="$VERSION" ./build/build-windows.sh
go run ./tools/avsign release -key "$KEY" -version "$VERSION" -notes "$NOTES" \
  -out "$CHANNEL" "build/dist/AVSuite-$VERSION-setup.exe"

# Keep the current installer and the one before it, so a client that read the
# previous manifest a moment ago can still finish its download.
ls -1t "$CHANNEL"/AVSuite-*-setup.exe 2>/dev/null | tail -n +3 | xargs -r rm -f
ls -l "$CHANNEL"
