#!/bin/sh
# One line install / update:
#   curl -fsSL https://github.com/OWNER/REPO/releases/latest/download/install.sh | sudo sh
set -eu

main() {
  repo="__REPO__" # filled in by the release workflow
  [ "$(id -u)" = 0 ] || { echo "sudo で実行してください" >&2; exit 1; }
  command -v dpkg >/dev/null || { echo "Debian か Ubuntu が必要です" >&2; exit 1; }
  arch=$(dpkg --print-architecture)
  case "$arch" in amd64 | arm64) ;; *) echo "対応していない CPU です: $arch" >&2; exit 1 ;; esac
  command -v curl >/dev/null || { apt-get update && apt-get install -y curl ca-certificates; }

  tmp=$(mktemp -d)
  trap 'rm -rf "$tmp"' EXIT
  base="https://github.com/$repo/releases/latest/download"
  for f in "vpnportal-linux-$arch" SHA256SUMS; do
    curl --proto '=https' --tlsv1.2 -fsSL -o "$tmp/$f" "$base/$f"
  done
  (cd "$tmp" && grep " vpnportal-linux-$arch\$" SHA256SUMS | sha256sum -c -)
  install -m 755 "$tmp/vpnportal-linux-$arch" /usr/local/bin/vpnportal
  /usr/local/bin/vpnportal setup
}

# Wrapped in a function so a half-downloaded script runs nothing.
main "$@"
