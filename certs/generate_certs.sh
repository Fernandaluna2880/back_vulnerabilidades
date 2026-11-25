#!/bin/sh
set -eu

CERT_DIR="${1:-./certs}"
mkdir -p "$CERT_DIR"

PRIVATE_KEY="${JWT_PRIVATE_KEY_PATH:-$CERT_DIR/jwt_private.pem}"
PUBLIC_KEY="${JWT_PUBLIC_KEY_PATH:-$CERT_DIR/jwt_public.pem}"
AES_KEY_FILE="${AES_KEY_PATH:-$CERT_DIR/aes.key}"
TLS_CERT="${TLS_CERT_PATH:-$CERT_DIR/tls.crt}"
TLS_KEY="${TLS_KEY_PATH:-$CERT_DIR/tls.key}"

if [ ! -f "$PRIVATE_KEY" ]; then
  openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$PRIVATE_KEY" 2>/dev/null
  chmod 600 "$PRIVATE_KEY"
fi

if [ ! -f "$PUBLIC_KEY" ]; then
  openssl rsa -in "$PRIVATE_KEY" -pubout -out "$PUBLIC_KEY" 2>/dev/null
  chmod 644 "$PUBLIC_KEY"
fi

if [ ! -f "$AES_KEY_FILE" ]; then
  openssl rand -base64 32 | tr -d '\n' > "$AES_KEY_FILE"
  chmod 600 "$AES_KEY_FILE"
fi

if [ ! -f "$TLS_CERT" ] || [ ! -f "$TLS_KEY" ]; then
  openssl req -x509 -newkey rsa:2048 -nodes -days 365 \
    -keyout "$TLS_KEY" -out "$TLS_CERT" \
    -subj "/C=MX/ST=Chiapas/L=Suchiapa/O=CyberPulse/OU=SOC/CN=localhost" \
    -addext "subjectAltName=DNS:localhost,DNS:cyberpulse.local,DNS:nginx,IP:127.0.0.1" 2>/dev/null
  chmod 600 "$TLS_KEY"
  chmod 644 "$TLS_CERT"
fi

echo "CyberPulse: material criptográfico listo en $CERT_DIR"
