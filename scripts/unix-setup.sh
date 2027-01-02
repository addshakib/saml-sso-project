#!/usr/bin/env bash
# Linux / macOS:  sudo ./scripts/unix-setup.sh      (adds hosts entries and trusts the lab CA system-wide)
set -euo pipefail
cd "$(dirname "$0")/.."
CA=certs/ca/ca.crt
[ -f "$CA" ] || { echo "certs/ca/ca.crt not found - run: docker compose run --rm setup all"; exit 1; }
for h in idp.example.com sp.example.com; do
  grep -qE "^127\.0\.0\.1[[:space:]].*\b$h\b" /etc/hosts || { echo "127.0.0.1 $h" >> /etc/hosts; echo "added hosts entry: $h"; }
done
if [ "$(uname)" = "Darwin" ]; then
  security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain "$CA"
else
  cp "$CA" /usr/local/share/ca-certificates/cse722-lab-ca.crt && update-ca-certificates
fi
echo "Done. Firefox (own store) and Chrome-on-Linux (NSS) need the manual import described in docs/01-SETUP-GUIDE.md."
