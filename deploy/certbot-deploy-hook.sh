#!/bin/sh
# Copia el certificado renovado de Let's Encrypt al volumen que usa nginx
# y recarga el proxy. Instalar como:
#   sudo cp deploy/certbot-deploy-hook.sh /etc/letsencrypt/renewal-hooks/deploy/cyberpulse.sh
#   sudo chmod 0755 /etc/letsencrypt/renewal-hooks/deploy/cyberpulse.sh
set -eu

DOMAIN="${DOMAIN:-cybpulse.duckdns.org}"
CERT_VOLUME="${CERT_VOLUME:-cyberpulse_certs}"
PROXY_CONTAINER="${PROXY_CONTAINER:-cyberpulse-proxy-1}"

docker run --rm \
  -v "${CERT_VOLUME}:/app/certs" \
  -v /etc/letsencrypt:/etc/letsencrypt:ro \
  alpine sh -c "cp /etc/letsencrypt/live/${DOMAIN}/fullchain.pem /app/certs/tls.crt \
    && cp /etc/letsencrypt/live/${DOMAIN}/privkey.pem /app/certs/tls.key \
    && chmod 644 /app/certs/tls.crt \
    && chmod 600 /app/certs/tls.key"

docker exec "${PROXY_CONTAINER}" nginx -s reload
echo "Certificado de ${DOMAIN} copiado y proxy recargado."
