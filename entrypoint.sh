#!/bin/sh
set -eu

CERT_DIR="$(dirname "${JWT_PRIVATE_KEY_PATH:-/app/certs/jwt_private.pem}")"
mkdir -p "$CERT_DIR"

sh /app/generate_certs.sh "$CERT_DIR"

exec /app/api
