#!/usr/bin/env bash
# Binarios fijados por versión. El checksum se comprueba antes de instalar.
set -euo pipefail

install_checked() {
  local url="$1"
  local sums_url="$2"
  local archive="$3"
  local binary="$4"
  local tmp
  tmp="$(mktemp -d)"
  curl -fsSL "$url" -o "$tmp/$archive"
  curl -fsSL "$sums_url" -o "$tmp/checksums.txt"
  (cd "$tmp" && grep " ${archive}$" checksums.txt | sha256sum -c -)
  case "$archive" in
    *.tar.gz) tar -xzf "$tmp/$archive" -C "$tmp" "$binary" ;;
    *) install -m 0755 "$tmp/$archive" "$tmp/$binary" ;;
  esac
  install -m 0755 "$tmp/$binary" "/usr/local/bin/$binary"
  rm -rf "$tmp"
}

install_checked \
  "https://github.com/google/osv-scanner/releases/download/v2.7.1/osv-scanner_linux_amd64" \
  "https://github.com/google/osv-scanner/releases/download/v2.7.1/osv-scanner_SHA256SUMS" \
  "osv-scanner_linux_amd64" \
  "osv-scanner"

install_checked \
  "https://github.com/aquasecurity/trivy/releases/download/v0.76.2/trivy_0.76.2_Linux-64bit.tar.gz" \
  "https://github.com/aquasecurity/trivy/releases/download/v0.76.2/trivy_0.76.2_checksums.txt" \
  "trivy_0.76.2_Linux-64bit.tar.gz" \
  "trivy"

install_checked \
  "https://github.com/anchore/grype/releases/download/v0.122.1/grype_0.122.1_linux_amd64.tar.gz" \
  "https://github.com/anchore/grype/releases/download/v0.122.1/grype_0.122.1_checksums.txt" \
  "grype_0.122.1_linux_amd64.tar.gz" \
  "grype"
