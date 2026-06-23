#!/bin/bash
# ScanTool Unix (Linux/macOS) Packaging Script
# Produces: dist/scantool-{linux|darwin}-{amd64|arm64}.tar.gz

set -e

VERSION="${VERSION:-1.0.0}"
BUILD_TIME=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
DIST_DIR="../dist"

LDFLAGS="-s -w -X main.Version=${VERSION} -X main.BuildTime=${BUILD_TIME}"

echo "=== ScanTool Unix Build ==="
echo "Version: ${VERSION}"
echo "Build Time: ${BUILD_TIME}"

mkdir -p "${DIST_DIR}"

# Detect platform
OS=$(uname -s | tr '[:upper:]' '[:lower:]')
ARCH=$(uname -m)
case "${ARCH}" in
    x86_64)  ARCH="amd64" ;;
    aarch64) ARCH="arm64" ;;
    arm64)   ARCH="arm64" ;;
esac

PLATFORM="${OS}-${ARCH}"
echo "Building for: ${PLATFORM}"

# Build CLI
echo "Building CLI binary..."
go build -ldflags "${LDFLAGS}" -o "${DIST_DIR}/scantool-cli" ../cmd/scantool-cli
echo "  CLI: OK"

# Build GUI
echo "Building GUI binary..."
CGO_ENABLED=1 go build -ldflags "${LDFLAGS}" -o "${DIST_DIR}/scantool" ../cmd/scantool
echo "  GUI: OK"

# Create archive
ARCHIVE_NAME="scantool-${PLATFORM}.tar.gz"
echo "Creating archive: ${ARCHIVE_NAME}..."
tar -czf "${DIST_DIR}/${ARCHIVE_NAME}" \
    -C "${DIST_DIR}" \
    scantool scantool-cli \
    -C .. \
    README.md config.example.json

echo "=== Build Complete: dist/${ARCHIVE_NAME} ==="

# Cross-compile for all platforms (optional)
if [ "${1}" = "--all" ]; then
    echo ""
    echo "=== Cross-compiling for all platforms ==="

    for TARGET in linux-amd64 linux-arm64 darwin-amd64 darwin-arm64; do
        GOOS="${TARGET%-*}"
        GOARCH="${TARGET##*-}"
        echo "Building for ${GOOS}/${GOARCH}..."

        GOOS=${GOOS} GOARCH=${GOARCH} go build -ldflags "${LDFLAGS}" \
            -o "${DIST_DIR}/scantool-cli-${TARGET}" ../cmd/scantool-cli

        tar -czf "${DIST_DIR}/scantool-${TARGET}.tar.gz" \
            -C "${DIST_DIR}" "scantool-cli-${TARGET}" \
            -C .. README.md config.example.json

        rm "${DIST_DIR}/scantool-cli-${TARGET}"
        echo "  ${TARGET}: OK"
    done
    echo "=== Cross-compile complete ==="
fi
