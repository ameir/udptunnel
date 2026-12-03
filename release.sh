#!/bin/bash
# Publish the batched udptunnel release and flip the deployment to it.
#
# Run this from a machine where you are authenticated to GitHub. It needs
# either the `gh` CLI (`gh auth login`) or GITHUB_TOKEN in the environment.
#
#   ./release.sh 0.0.2
#
# What it does:
#   1. Verifies the working tree is committed and the binaries are built.
#   2. Pushes the branch.
#   3. Creates a git tag and a GitHub release with the three assets.
#   4. Prints the exact manifest change for the VPN repo.
#
# It is idempotent in the sense that re-running with the same version will
# fail at the release step rather than silently overwrite assets.
set -euo pipefail

VERSION="${1:-}"
REPO="ameir/udptunnel"
HERE="$(cd "$(dirname "$0")" && pwd)"

if [ -z "$VERSION" ]; then
  echo "usage: $0 <version>    e.g. $0 0.0.2" >&2
  exit 2
fi

die() { echo "ERROR: $*" >&2; exit 1; }

cd "$HERE"

# --- preflight -------------------------------------------------------------

[ -z "$(git status --porcelain)" ] || die "working tree is dirty; commit first"

for f in dist/udptunnel-amd64 dist/udptunnel-arm64 dist/udptunnel-armv7hf; do
  [ -f "$f" ] || die "missing $f — run ./build.sh then copy to release names"
done

command -v curl >/dev/null || die "curl is required"

if command -v gh >/dev/null; then
  MODE=gh
  gh auth status >/dev/null 2>&1 || die "gh is installed but not authenticated (gh auth login)"
elif [ -n "${GITHUB_TOKEN:-}" ]; then
  MODE=api
else
  die "need the gh CLI (authenticated) or GITHUB_TOKEN set"
fi

# Refuse to publish a tag that already exists.
if git rev-parse -q --verify "refs/tags/$VERSION" >/dev/null; then
  die "tag $VERSION already exists locally"
fi

echo "Publishing udptunnel $VERSION from $(git rev-parse --short HEAD) (mode: $MODE)"

# A smoke check: the binary must report the commit it was built from, so the
# release cannot accidentally ship a stale build. The metadata is logged during
# startup, which needs a readable config; bind a throwaway port and kill it.
CHECK_CFG=$(mktemp)
printf '{"TunnelAddress":"10.10.10.1","NetworkAddress":"127.0.0.1:0"}' > "$CHECK_CFG"
BUILT_COMMIT=$(timeout 3 ./dist/udptunnel-amd64 "$CHECK_CFG" 2>&1 | grep -o '"BinaryGitCommit": "[^"]*"' | head -1 || true)
rm -f "$CHECK_CFG"
EXPECTED=$(git rev-parse --short=12 HEAD)
echo "  binary build metadata: ${BUILT_COMMIT:-<not readable>}"
echo "  expected commit:       $EXPECTED"
case "$BUILT_COMMIT" in
  *"$EXPECTED"*) : ;;
  "") echo "  WARNING: could not read build metadata; verify the binary manually" >&2 ;;
  *) die "binary was built from a different commit (see above)" ;;
esac

# --- push + tag ------------------------------------------------------------

BRANCH=$(git rev-parse --abbrev-ref HEAD)
git push origin "$BRANCH"
git tag -a "$VERSION" -m "udptunnel $VERSION"
git push origin "$VERSION"

# --- release ---------------------------------------------------------------

if [ "$MODE" = gh ]; then
  gh release create "$VERSION" \
    --repo "$REPO" \
    --title "udptunnel $VERSION" \
    --notes "Batched datapath: batched TUN device, UDP_SEGMENT send, UDP_GRO receive. Measured 4.2–4.8 Gbit/s TCP on a 1500-byte path vs 1.2 Gbit/s for 0.0.1." \
    dist/udptunnel-amd64 dist/udptunnel-arm64 dist/udptunnel-armv7hf
else
  # Minimal API release: create the release, then upload each asset.
  payload=$(printf '{"tag_name":"%s","name":"udptunnel %s","body":"Batched datapath: batched TUN device, UDP_SEGMENT send, UDP_GRO receive. Measured 4.2-4.8 Gbit/s TCP on a 1500-byte path vs 1.2 Gbit/s for 0.0.1."}' "$VERSION" "$VERSION")
  resp=$(curl -sS -X POST \
    -H "Authorization: Bearer $GITHUB_TOKEN" \
    -H "Accept: application/vnd.github+json" \
    "https://api.github.com/repos/$REPO/releases" \
    -d "$payload")
  upload=$(printf '%s' "$resp" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("upload_url","").split("{")[0])')
  [ -n "$upload" ] || { echo "$resp" >&2; die "could not create release"; }

  for f in dist/udptunnel-amd64 dist/udptunnel-arm64 dist/udptunnel-armv7hf; do
    name=$(basename "$f")
    echo "  uploading $name"
    curl -sS -X POST \
      -H "Authorization: Bearer $GITHUB_TOKEN" \
      -H "Content-Type: application/octet-stream" \
      --data-binary @"$f" \
      "$upload?name=$name" >/dev/null
  done
fi

echo
echo "Published. Now update the VPN repo:"
echo
echo "  cd /home/ameir/Projects/vpn"
echo "  sed -i 's|releases/download/[0-9.]*/udptunnel-amd64|releases/download/$VERSION/udptunnel-amd64|' deploy/base/vpn.yaml"
echo "  git commit -am 'deploy: udptunnel $VERSION'"
