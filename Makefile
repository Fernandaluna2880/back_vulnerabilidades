COMPOSE ?= docker compose

.PHONY: help setup up down restart logs ps health test certs local frontend

help:
	@echo "setup     - crea .env desde .env.example"
	@echo "up        - levanta PostgreSQL, Redis, API y proxy TLS (https://localhost)"
	@echo "down      - detiene el stack (los datos se conservan)"
	@echo "restart   - reinicia el stack"
	@echo "logs      - sigue los logs de todos los servicios"
	@echo "ps        - muestra el estado de los servicios"
	@echo "health    - consulta /healthz y /readyz a través del proxy"
	@echo "test      - ejecuta go test ./..."
	@echo "certs     - genera llaves locales en ./certs (modo local)"
	@echo "local     - ejecuta la API con go run contra los servicios dockerizados"
	@echo "frontend  - levanta también el frontend en http://localhost:3000"

setup:
	@cp -n .env.example .env || true

up: setup
	$(COMPOSE) up -d --build

down:
	$(COMPOSE) down

restart: down up

logs:
	$(COMPOSE) logs -f

ps:
	$(COMPOSE) ps

health:
	@curl -kfsS https://localhost/healthz && echo
	@curl -kfsS https://localhost/readyz && echo

test:
	go test ./...

certs:
	sh ./certs/generate_certs.sh ./certs

local: certs
	$(COMPOSE) up -d postgres redis
	DATABASE_URL='postgresql://cyberpulse:cyberpulse_dev@127.0.0.1:5432/cyberpulse?sslmode=disable' \
	REDIS_URL='redis://127.0.0.1:6379/0' \
	JWT_PRIVATE_KEY_PATH='certs/jwt_private.pem' \
	JWT_PUBLIC_KEY_PATH='certs/jwt_public.pem' \
	AES_KEY_PATH='certs/aes.key' \
	CORS_ALLOWED_ORIGINS='http://localhost:5173,http://localhost:8080' \
	go run ./cmd/api

frontend: setup
	$(COMPOSE) --profile frontend up -d --build
