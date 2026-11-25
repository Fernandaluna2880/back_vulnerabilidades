FROM golang:1.22-alpine AS builder

RUN apk add --no-cache git ca-certificates

WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY . .

RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/api ./cmd/api

FROM alpine:3.20

RUN apk add --no-cache ca-certificates openssl tzdata \
    && addgroup -S app \
    && adduser -S app -G app \
    && mkdir -p /app/certs \
    && chown -R app:app /app

WORKDIR /app

COPY --from=builder /out/api /app/api
COPY entrypoint.sh /app/entrypoint.sh
COPY certs/generate_certs.sh /app/generate_certs.sh

RUN chmod 0755 /app/entrypoint.sh /app/generate_certs.sh

USER app

ENV APP_PORT=8080 \
    JWT_PRIVATE_KEY_PATH=/app/certs/jwt_private.pem \
    JWT_PUBLIC_KEY_PATH=/app/certs/jwt_public.pem \
    AES_KEY_PATH=/app/certs/aes.key \
    TLS_CERT_PATH=/app/certs/tls.crt \
    TLS_KEY_PATH=/app/certs/tls.key

EXPOSE 8080

ENTRYPOINT ["/app/entrypoint.sh"]
