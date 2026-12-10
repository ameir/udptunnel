#!/bin/bash
set -euo pipefail

# The release asset name is fixed, not derived from the checkout directory: a
# clone named udptunnel-main or a CI build in another directory must still
# produce udptunnel-<arch> names and a sha256sum.txt that matches the release
# manifest.
BIN=udptunnel
BUILD_TIME=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
GIT_COMMIT=$(git rev-parse --short=12 HEAD 2>/dev/null || echo unknown)
# VERSION defaults to the exact git tag when building from one, otherwise a
# vcs-derived version, otherwise "devel". It is stamped into main.version so a
# release binary reports its identity even without module metadata.
if [ -z "${VERSION:-}" ]; then
  VERSION=$(git describe --tags --exact-match 2>/dev/null || echo devel)
fi
LDFLAGS="-s -w -X main.buildTime=${BUILD_TIME} -X main.gitCommit=${GIT_COMMIT} -X main.version=${VERSION}"

mkdir -p dist

# These names are the release asset names, so a build can be uploaded
# as-is. The 32-bit ARM build is labelled armv7hf (hard-float ABI), which
# is what the 0.0.1 release and the deployment manifest use.
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -ldflags="${LDFLAGS}" -o "dist/${BIN}-amd64" .
GOOS=linux GOARCH=arm GOARM=7 CGO_ENABLED=0 go build -ldflags="${LDFLAGS}" -o "dist/${BIN}-armv7hf" .
GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -ldflags="${LDFLAGS}" -o "dist/${BIN}-arm64" .

sha256sum "dist/${BIN}"-* > dist/sha256sum.txt
echo "built ${VERSION} (${GIT_COMMIT}) -> dist/"
