# CyberPulse backend

API REST de una plataforma SOC: gestión de activos, análisis de inteligencia de amenazas, credenciales filtradas, incidentes, métricas y alertas en tiempo real.

Stack: **Go 1.22 + Gin**, **PostgreSQL 16**, **Redis 7**, **nginx** (TLS local y proxy inverso), **Docker Compose**.

---

## 1. Arranque rápido

```bash
cp .env.example .env          # opcional: hay valores por defecto
docker compose up -d --build  # o: make up
```

| Servicio | URL | Uso |
| --- | --- | --- |
| proxy | `https://localhost` | TLS, Swagger y API (clientes externos) |
| proxy (HTTP) | `http://localhost/api/v1` | API usada por el frontend dockerizado |
| api | `http://api:8080` (solo en la red Docker) | Gin |
| postgres | `127.0.0.1:5432` | Datos persistentes |
| redis | `127.0.0.1:6379` | Sesiones, límites y cola |

Comprobaciones y Swagger:

```bash
curl -k https://localhost/healthz
curl -k https://localhost/readyz
# https://localhost/swagger/index.html  (certificado autofirmado: aceptar aviso)
```

Usuarios en el primer arranque:

- **Modo real (por defecto, `SEED_DEMO_DATA=false`)**: solo se crea la cuenta administradora indicada en `BOOTSTRAP_ADMIN_EMAIL` y `BOOTSTRAP_ADMIN_PASSWORD` cuando la tabla `users` está vacía.
- **Modo demo (`SEED_DEMO_DATA=true`)**: se crean las siguientes cuentas de demostración, además de datos ficticios. No usar en producción.

| Email | Contraseña | Rol |
| --- | --- | --- |
| `admin@cyberpulse.local` | `Admin!2026Secure` | admin |
| `analyst@cyberpulse.local` | `Analyst!2026Secure` | analyst |
| `viewer@cyberpulse.local` | `Viewer!2026Secure` | viewer |

Frontend: el de Vite (`../front_vulnerabilidades`, `npm run dev`) se abre en `http://localhost:5173` y proxya sus llamadas a `https://localhost`; el dockerizado (`make frontend`) usa `http://localhost:3000` y llama a `http://localhost/api/v1` para evitar el aviso del certificado.

---

## 2. Dónde encontrar lo más importante

Referencia rápida para ubicarse en el proyecto sin recorrer todo el código.

| Si buscas... | Dónde está | Por qué importa |
| --- | --- | --- |
| **Arranque de la app** | `cmd/api/main.go` | Punto de entrada: carga config, conecta DB/Redis, registra middlewares/rutas, arranca workers y shutdown. |
| **Rutas / endpoints** | `cmd/api/main.go` (registro) + `internal/handlers/` | Define la API expuesta; cada handler atiende un recurso (`auth`, `assets`, `scan`, `threat`, `incident`, etc.). |
| **Lógica de negocio** | `internal/services/` | Reglas principales: auth/MFA, orquestación de análisis, workers, incidentes y tiempo real. |
| **Consultas SQL / persistencia** | `internal/database/store.go` + `internal/database/migrations/` | `store.go` concentra consultas; migraciones definen esquema, índices y vistas. |
| **Modelos y contratos** | `internal/models/models.go` | Entidades, requests/responses y validaciones del dominio. |
| **Configuración y entorno** | `internal/config/config.go` + `.env.example` | Variables, defaults, validación y modo real estricto por proveedor. |
| **Seguridad** | `internal/crypto/`, `internal/middleware/`, `internal/redis/token_store.go` | JWT, Argon2id, AES, MFA/TOTP, RBAC, rate limit, sanitización y manejo de sesiones. |
| **Integraciones threat intel** | `internal/services/threat_intel/` | Clientes LeakCheck, Shodan, VirusTotal; APIs reales, scoring y confianza derivada. |
| **Tiempo real** | `internal/services/realtime_hub.go` + `internal/handlers/events_handler.go` | Publicación y entrega de eventos por SSE/WebSocket. |
| **Infra/ejecución** | `compose.yaml`, `Dockerfile`, `Makefile`, `deploy/nginx.conf` | Cómo se levanta, construye y expone el proyecto. |
| **Documentación API** | `docs/` + `https://localhost/swagger/index.html` | Swagger/OpenAPI generado desde anotaciones. |

### 2.1 Mapa detallado del código

| Ruta | Qué contiene |
| --- | --- |
| `cmd/api/main.go` | **Punto de entrada**. Carga configuración, conecta DB/Redis, genera JWT manager, crea servicios, monta middlewares y rutas, arranca workers y hace shutdown graceful. |
| `internal/config/config.go` | Lectura y validación de variables de entorno, TTLs, CORS, modo real estricto/sandbox y carga/generación de la llave AES. |
| `internal/models/models.go` | Entidades (User, Asset, Scan, Finding, ThreatEvent, Incident, AuditLog, DashboardMetrics), structs de request/response y validaciones personalizadas (`uuid`, `strong_password`). |
| `internal/models/errors.go` | Errores de dominio; `handlers/response.go` los traduce a códigos HTTP. |
| `internal/handlers/` | Capa HTTP: un archivo por recurso (`auth`, `assets`, `scan`, `threat`, `incident`, `metrics`, `events`, `user`). `api.go` es el contenedor de dependencias; `response.go` tiene helpers comunes. |
| `internal/middleware/` | `auth.go` (JWT + usuario en contexto), `rbac.go` (roles), `rate_limit.go`, `sanitize.go`, `security.go` (cabeceras), `context.go`. |
| `internal/services/auth_service.go` | Login, MFA, refresh con rotación y detección de reuso, logout, registro de usuarios. |
| `internal/services/analysis_worker.go` | Pool de workers que consume la cola de Redis y persiste resultados de escaneo. |
| `internal/services/orchestrator.go` | Selecciona proveedores, los ejecuta en paralelo con semáforo y unifica resultados. |
| `internal/services/incident_service.go` | Reglas de negocio de incidentes: bitácora, auditoría y eventos en tiempo real. |
| `internal/services/realtime_hub.go` | Bus in-memory que distribuye eventos por usuario/rol a SSE y WebSocket. |
| `internal/services/threat_intel/` | Clientes de **LeakCheck**, **Shodan** y **VirusTotal**, APIs reales y `common.go` con scoring/severidad y confianza derivada de la evidencia. |
| `internal/database/db.go` | Pool pgx, reintento de conexión y ejecución de migraciones embebidas. |
| `internal/database/migrations/` | `001_init.sql` (tablas), `002_indexes.sql`, `003_views.sql`, `004_asset_risk_fix.sql` (recrea las vistas), `005_leakcheck_provider.sql` (proveedor LeakCheck). |
| `internal/database/seeder.go` | Bootstrap de la cuenta administradora. Los datos de demostración solo se cargan con `SEED_DEMO_DATA=true`; en modo real también elimina registros `seed` de versiones anteriores. |
| `internal/database/store.go` | Todas las consultas SQL y mapeo a modelos, incluido el cálculo de métricas del dashboard. |
| `internal/redis/client.go` | Cliente Redis con timeout y ping inicial. |
| `internal/redis/token_store.go` | Refresh tokens por familias, rotación, blacklist de JTI, desafíos MFA y anti-replay de códigos TOTP. |
| `internal/redis/rate_limiter.go` | Contador atómico por IP/ruta usando un script Lua. |
| `internal/redis/queue.go` | Cola de análisis (`LPUSH`/`BRPOP`). |
| `internal/crypto/` | `password.go` (Argon2id + pepper), `jwt.go` (RS256), `aes.go` (AES-256-GCM), `totp.go` (MFA con QR). |
| `docs/` | Anotaciones Swagger generadas: `docs.go` (embebido), `swagger.json/yaml`, `openapi3.*` y `generate_openapi3.py`. |
| `certs/generate_certs.sh` | Genera llaves RSA, llave AES y certificado TLS autofirmado. |
| `deploy/nginx.conf` | Reverse proxy: HTTPS para clientes, HTTP para el frontend dockerizado, soporte SSE/WebSocket. |
| `compose.yaml`, `Dockerfile`, `entrypoint.sh`, `Makefile` | Orquestación, build de la imagen y generación de certificados al arrancar. |

### 2.2 Puntos modificados — localización rápida

Todos los cambios llevan un comentario con prefijo `[MODIFICADO ...]`. Para encontrarlos:

```bash
grep -rn '\[MODIFICADO' --include='*.go' .
```

| Tema | Archivo | Marcador |
| --- | --- | --- |
| **LeakCheck** | `internal/services/threat_intel/leakcheck.go` | API pública sin clave (email/usuario/hash) y Pro v2 opcional con `LEAKCHECK_API_KEY` |
| **VirusTotal** | `internal/services/threat_intel/virustotal.go` | `[MODIFICADO - VIRUSTOTAL]` (API v3, header `x-apikey`) |
| **Shodan** | `internal/services/threat_intel/shodan.go` | `[MODIFICADO - SHODAN]` (host real, query param `key`) |
| **2FA / MFA** | `internal/crypto/totp.go` | `[MODIFICADO - 2FA/MFA]` (TOTP, QR, validación) |
| **2FA / MFA** | `internal/services/auth_service.go` | `[MODIFICADO - 2FA/MFA]` (setup/enable/disable/verify) |
| **2FA / MFA** | `internal/handlers/auth_handler.go` | `[MODIFICADO - 2FA/MFA]` (endpoints `/auth/mfa/*`) |
| **Modo real estricto** | `internal/config/config.go` | `Load`, `SandboxFor` y `UseSandbox` (sin datos simulados por defecto) |
| **Mapa en el código** | `cmd/api/main.go` | `MAPA RÁPIDO` (justo antes de `main()`) |

---

## 3. Arquitectura general

```
   Navegador / cliente
          │  HTTPS (:443)  o  HTTP (:80/api)
          ▼
     nginx (deploy/nginx.conf)
          │  http://api:8080
          ▼
   Gin router (cmd/api/main.go)
          │
          ├─ middlewares globales: RequestID → SecurityHeaders → Sanitize → CORS
          ├─ /api/v1 públicos: login, MFA verify, refresh
          └─ /api/v1 protegidos: Auth(JWT) → RateLimit → RequireRole(rol)
                    │
                    ▼
             Handler (internal/handlers)
                    │
                    ▼
             Service (internal/services) ──► Redis (sesiones, límites, cola)
                    │
                    ▼
             Store (internal/database/store.go) ──► PostgreSQL
```

Los workers de análisis son consumidores en segundo plano del mismo Redis: el handler solo encola un trabajo y responde `202`; el worker lo procesa y publica el resultado por el `RealtimeHub`.

---

## 4. Capas y responsabilidades

### 4.1 Configuración y arranque

`config.Load()` valida que existan `DATABASE_URL` y `REDIS_URL`, comprueba límites numéricos y define el modo de datos:

- **LeakCheck siempre está disponible sin clave** mediante su API pública gratuita (1 req/s). `LEAKCHECK_API_KEY` es opcional y activa la Pro API v2 (registros completos).
- `SANDBOX_MODE=never` (por defecto): **solo APIs reales**. Si un proveedor no tiene clave o falla, devuelve error y el escaneo se marca como fallido; nunca inventa hallazgos.
- `SANDBOX_MODE=always`: genera datos simulados deterministas. Reservado para demos y pruebas explícitas.
- `SEED_DEMO_DATA=false` (por defecto): no inserta activos, escaneos, amenazas ni incidentes de demostración. Solo crea la cuenta administradora inicial definida por `BOOTSTRAP_ADMIN_EMAIL`/`BOOTSTRAP_ADMIN_PASSWORD` cuando la tabla `users` está vacía.

La llave AES se lee de `AES_256_KEY` (base64 de 32 bytes) o se genera en `AES_KEY_PATH`. Las llaves RSA y el certificado TLS los crea `certs/generate_certs.sh` antes de iniciar la API.

`main.go` también configura CORS, graceful shutdown (15 s) y la cabecera `X-Request-ID` para trazabilidad.

### 4.2 Capa HTTP

- **Handlers**: validan JSON con `validator`, extraen usuario/IP y delegan al servicio. No contienen SQL.
- **Respuestas**: `handlers/response.go` define el formato de error `{"error": "...", "details": [...]}` y mapea errores de dominio a 404/403/409/401/500.
- **Paginación**: `?limit=…&offset=…` (máx. 200).
- **Middleware de seguridad**:
  - `Auth`: exige `Authorization: Bearer <JWT>`; en `/events/*` acepta `?token=` porque `EventSource` no puede enviar cabeceras.
  - `RequireRole`: `admin`, `analyst`, `viewer`.
  - `RateLimit`: ventana fija en Redis; expone `X-RateLimit-Limit` y `X-RateLimit-Remaining`.
  - `Sanitize`: limita el cuerpo, rechaza patrones de inyección SQL y limpia etiquetas `script`/atributos `on*`/`javascript:` (excepto campos sensibles como `password` o `code`).
  - `SecurityHeaders`: CSP, HSTS cuando hay TLS o `X-Forwarded-Proto: https`, etc.

### 4.3 Seguridad y sesiones

| Mecanismo | Dónde | Detalle |
| --- | --- | --- |
| Contraseñas | `crypto/password.go` | Argon2id (64 MB, 3 iteraciones) + `PASSWORD_PEPPER`; comparación en tiempo constante. |
| Access token | `crypto/jwt.go` | JWT **RS256**, 15 min por defecto, con `iss`, `aud`, `jti`, rol y familia de sesión. |
| Refresh token | `redis/token_store.go` | Token opaco httpOnly cookie en `/api/v1/auth`, rotado en cada refresco; si se reutiliza uno antiguo se revoca toda la familia. |
| MFA | `crypto/totp.go`, `services/auth_service.go` | TOTP de 6 dígitos/30 s, QR en PNG data URL, secreto cifrado con AES y códigos de un solo uso en Redis. |
| Cifrado | `crypto/aes.go` | AES-256-GCM (prefijo `v1:`) para credenciales de activos y secretos MFA. |
| Bloqueo de cuenta | `services/auth_service.go` | 5 intentos fallidos → bloqueo de 15 min y alerta en tiempo real. |

### 4.4 Persistencia

- `db.go` aplica migraciones embebidas y registra las versiones en `schema_migrations`.
- El modelo es multiusuario: casi todas las consultas filtran por `owner_id`; los administradores pueden ver todo (`admin` flag).
- `store.go` contiene consultas parametrizadas (sin concatenación SQL) y funciones `scanXxx` para mapear filas.
- `seeder.go` solo crea la cuenta administradora inicial si no hay usuarios. Los datos de demostración requieren `SEED_DEMO_DATA=true` y, en modo real, se eliminan los registros no-live antiguos: `seed`, `sandbox` y `sandbox-fallback` (escaneos, hallazgos, amenazas, incidentes, activos y auditoría).
- Las cuentas sembradas por versiones anteriores (`admin@cyberpulse.local`, etc.) no se eliminan automáticamente: rótalas o desactívalas antes de usar la aplicación con datos reales.
- Las vistas `v_asset_risk` y `v_security_posture` alimentan el dashboard.

### 4.5 Redis

Tres usos claramente separados:

1. **Sesiones** (`token_store.go`): refresh tokens, familias, JTI de access tokens en blacklist, challenges MFA y anti-replay TOTP.
2. **Rate limiting** (`rate_limiter.go`): `INCR` + `PEXPIRE` atómico por IP y ruta.
3. **Cola de análisis** (`queue.go`): `EnqueueAnalysis` desde el handler y `DequeueAnalysis` (BRPOP) desde los workers.

### 4.6 Servicios y flujos

**Login** (`auth_service.go`): valida credenciales → comprueba estado/bloqueo → si MFA activo emite challenge de 5 min → si no, crea familia de sesión, access JWT y refresh cookie.

**Escaneo asíncrono**:

```
POST /scans → handler encola uno o más trabajos → 202 {scan_ids}
   ↓ (worker pool, ThreatIntelWorkers goroutines)
Orchestrator.Analyze → LeakCheck/Shodan/VirusTotal en paralelo → findings + threat_events
   ↓
UpdateScan(completed) → RealtimeHub.Publish("scan_completed")
```

Modo real estricto (por defecto): los clientes consultan las APIs y, si una fuente falla o falta su clave, devuelven error en lugar de simular datos. El campo `source` del escaneo y del resultado indica `live`; `sandbox` solo aparece si se activa explícitamente `SANDBOX_MODE=always`.

**Modelo de riesgo y confianza**

- `score` por hallazgo y `risk_score` por escaneo van de 0 a 100. El `risk_score` del escaneo es el **máximo** entre los proveedores consultados.
- LeakCheck: `35 + 4×(coincidencias) + 3×(tipos de dato)`, con tope 98; sin coincidencias devuelve 4.
- Shodan: base 8, más un peso por puerto sensible y 12 por cada vulnerabilidad reportada.
- VirusTotal: `9×(motores maliciosos) + 4×(sospechosos) + 0.4×|reputación negativa|`.
- Severidad: `info <20`, `low ≥20`, `medium ≥40`, `high ≥65`, `critical ≥85`.
- `confidence` (0–99) es una **heurística derivada de la evidencia** real: más fuentes, campos expuestos, puertos o detecciones elevan el valor. No es una probabilidad reportada por la API.

**Incidentes** (`incident_service.go`): creación/actualización/resolución con bitácora (`incident_events`), auditoría y notificación por usuario.

**Tiempo real** (`realtime_hub.go`, `events_handler.go`): suscriptores por usuario/rol; `Publish` envía a ese usuario **y** a todos los admins/analysts. SSE usa canales con buffer y `keepalive` de 15 s; WebSocket valida `Origin` contra CORS.

---

## 5. Endpoints

Base: `/api/v1`. Los roles indican quién puede llamarlos (admin/analyst/viewer).

| Grupo | Endpoints | Roles |
| --- | --- | --- |
| Salud | `GET /healthz`, `GET /readyz`, `GET /swagger/*any` | públicos (fuera de `/api/v1`) |
| Auth público | `POST /auth/login`, `POST /auth/mfa/verify`, `POST /auth/refresh` | públicos |
| Auth privado | `GET /auth/me`, `POST /auth/logout`, `POST /auth/mfa/setup`, `/mfa/enable`, `/mfa/disable` | todos |
| Usuarios | `POST /auth/register`, `GET /users`, `POST /users`, `GET /users/audit`, `PATCH /users/:id/role`, `PATCH /users/:id/active` | admin |
| Activos | `GET /assets`, `GET /assets/:id` | todos |
| Activos (escritura) | `POST /assets`, `PATCH /assets/:id`, `DELETE /assets/:id` | admin, analyst |
| Escaneos | `POST /scans/lookup`, `GET /scans`, `GET /scans/:id` | todos |
| Escaneos (escritura) | `POST /scans` | admin, analyst |
| Amenazas | `GET /threats` | todos |
| Amenazas (escritura) | `PATCH /threats/:id/read` | admin, analyst |
| Incidentes | `GET /incidents`, `GET /incidents/:id` | todos |
| Incidentes (escritura) | `POST /incidents`, `PATCH /incidents/:id`, `POST /incidents/:id/events`, `POST /incidents/:id/resolve`, `DELETE /incidents/:id` | admin, analyst |
| Métricas | `GET /metrics/dashboard` | todos |
| Tiempo real | `GET /events/stream` (SSE), `GET /events/ws` (WebSocket) | todos |

Ejemplo de login y uso del token:

```bash
TOKEN=$(curl -k -s -X POST https://localhost/api/v1/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"email":"admin@cyberpulse.local","password":"Admin!2026Secure"}' | jq -r .access_token)

curl -k https://localhost/api/v1/auth/me -H "Authorization: Bearer $TOKEN"
```

---

## 6. Documentación de la API

Las anotaciones `// @...` sobre cada handler alimentan Swagger:

```bash
# Regenerar swagger.json / swagger.yaml (requiere swag)
swag init -g cmd/api/main.go -o docs
python3 docs/generate_openapi3.py docs   # convierte a OpenAPI 3
```

`docs/docs.go` se importa con `_ "cyberpulse/backend/docs"` en `main.go`, por eso `/swagger/index.html` funciona sin archivos externos.

---

## 7. Variables de entorno importantes

| Variable | Default | Para qué sirve |
| --- | --- | --- |
| `APP_ENV` | `development` | `production` activa modo release y cookies `Secure`. |
| `APP_PORT` | `8080` | Puerto de Gin dentro del contenedor. |
| `DATABASE_URL`, `REDIS_URL` | — | Obligatorias. |
| `POSTGRES_USER/PASSWORD/DB` | `cyberpulse` | Usuario creado por el contenedor de PostgreSQL. |
| `JWT_PRIVATE_KEY_PATH`, `JWT_PUBLIC_KEY_PATH` | `/app/certs/...` | Llaves RSA para RS256. |
| `AES_256_KEY` o `AES_KEY_PATH` | `/app/certs/aes.key` | Llave de 32 bytes para cifrado. |
| `PASSWORD_PEPPER` | valor de ejemplo | Secreto adicional del hash de contraseñas. |
| `CORS_ALLOWED_ORIGINS` | localhost:5173/3000, https://localhost | Orígenes permitidos (también valida `Origin` en WebSocket). |
| `ACCESS_TOKEN_TTL`, `REFRESH_TOKEN_TTL` | `15m`, `168h` | Vigencia de tokens. |
| `RATE_LIMIT_PER_MINUTE`, `LOGIN_RATE_LIMIT_PER_MINUTE` | `120`, `10` | Límites general y de login. |
| `MAX_REQUEST_BODY_BYTES` | `1048576` | Tope del cuerpo JSON. |
| `LEAKCHECK_API_KEY` / `LEAKCHECK_APIKEY` | vacía | Opcional. Sin clave se usa la API pública gratuita de LeakCheck; con clave, la Pro API v2. |
| `SHODAN_API_KEY`, `VIRUSTOTAL_API_KEY` | vacías | Proveedores reales. Sin clave, ese proveedor devuelve error (sin datos simulados). |
| `SANDBOX_MODE` | `never` | `never`/`auto` = solo APIs reales; `always` = datos simulados para demos y pruebas. |
| `SEED_DEMO_DATA` | `false` | Si es `true`, inserta datos de demostración solo cuando la base no tiene usuarios. |
| `BOOTSTRAP_ADMIN_EMAIL`, `BOOTSTRAP_ADMIN_PASSWORD` | vacías | Crean la cuenta administradora inicial cuando `users` está vacía y el modo demo está desactivado. |
| `THREAT_INTEL_TIMEOUT`, `THREAT_INTEL_WORKERS` | `12s`, `4` | Timeout por proveedor y nº de workers. |

La lista completa está en `.env.example`.

### 7.1 LeakCheck en 3 pasos (sin tarjeta ni API key)

1. **Probar la API pública** (no requiere registro):
   ```bash
   curl "https://leakcheck.io/api/public?check=tu-correo@ejemplo.com"
   ```
   Devuelve `found`, `fields` y `sources` (fuentes y tipos de datos, nunca los valores).
2. **Configurar el proyecto**: no hace falta clave. Deja `LEAKCHECK_API_KEY` vacía y arranca la API. El cliente ya usa `https://leakcheck.io/api/public`.
3. **Cumplir la atribución**: la API pública es gratis incluso para uso comercial si muestras un enlace **“Powered by LeakCheck”**. La UI del escáner ya lo incluye.

**¿Quieres registros completos? (opcional, plan Pro desde $9.99/mes)**

1. Crea una cuenta en [leakcheck.io](https://leakcheck.io).
2. Entra en **Account settings → API** y copia tu clave (≥ 40 caracteres).
3. Expórtala como `LEAKCHECK_API_KEY` (o `LEAKCHECK_APIKEY`) en `.env` y reinicia:
   ```bash
   LEAKCHECK_API_KEY=tu_clave_de_leakcheck
   ```
   Con clave, el cliente usa `https://leakcheck.io/api/v2/query/{query}` y el header `X-API-Key`.

> La API pública acepta email, hash SHA256 de email truncado a 24 caracteres o usuario (mín. 3). Para dominios/IPs usa Shodan o VirusTotal.

---

## 8. Pruebas y mantenimiento

```bash
go test ./...                 # toda la suite (usa miniredis, no necesita Redis externo)
make test                     # atajo
make logs                     # logs de todos los contenedores
make ps                       # estado
docker compose down -v        # reset total: borra datos, Redis y certificados
```

Hay tests de configuración, cripto, modelos, store con DB simulada, Redis (rotación de tokens y cola) y orquestador.

### Modo local sin contenedor de la API

```bash
docker compose up -d postgres redis
make local     # genera ./certs y ejecuta go run ./cmd/api en :8080
```

Si usas el frontend de Vite en este modo, cambia su proxy/`VITE_API_URL` a `http://localhost:8080`.

---

## 9. Cómo extenderlo

| Quieres añadir… | Toca estos archivos |
| --- | --- |
| Un endpoint | Ruta en `cmd/api/main.go`, handler en `internal/handlers/`, request/response en `models.go`, anotaciones Swagger. |
| Una regla de negocio | Service correspondiente en `internal/services/`. |
| Una columna/tabla | Nueva migración `00N_*.sql`, modelo en `models.go` y consultas en `database/store.go`. |
| Un proveedor de inteligencia | Cliente en `services/threat_intel/`, registro en `orchestrator.go`, clave en `config.go` y validación en `ScanRequest`. |
| Una protección global | Middleware en `internal/middleware/` y registrarlo en `main.go`. |
| Un evento en tiempo real | `RealtimeEvent` + `Publish`/`PublishToUser` desde el service y suscripción en `events_handler.go`. |

---

## 10. Solución de problemas

- **`https://localhost` muestra aviso de certificado**: es autofirmado; acéptalo o usa `http://localhost/api/v1`.
- **`/readyz` devuelve 503**: revisa que PostgreSQL y Redis estén healthy (`docker compose ps`).
- **El frontend no conecta**: comprueba `CORS_ALLOWED_ORIGINS` y que el proxy esté arriba; el frontend dockerizado usa `http://localhost/api/v1`.
- **Se perdió la contraseña admin**: `docker compose down -v` y vuelve a arrancar para regenerar la semilla.
- **Puertos ocupados (80/443/5432/6379)**: ajusta los mapeos en `compose.yaml`.
