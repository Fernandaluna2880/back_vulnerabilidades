package config

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

type Config struct {
	AppEnv                 string
	AppPort                string
	DatabaseURL            string
	RedisURL               string
	JWTPrivateKeyPath      string
	JWTPublicKeyPath       string
	AESSecret              []byte
	AccessTTL              time.Duration
	RefreshTTL             time.Duration
	PasswordPepper         string
	CORSOrigins            []string
	RateLimitPerMinute     int
	LoginRateLimit         int
	MaxRequestBodyBytes    int64
	LeakCheckAPIKey        string
	ShodanAPIKey           string
	VirusTotalAPIKey       string
	ThreatIntelTimeout     time.Duration
	ThreatIntelWorkers     int
	SandboxMode            bool
	SandboxModeSetting     string
	SeedDemoData           bool
	BootstrapAdminEmail    string
	BootstrapAdminPassword string
	BootstrapAdminName     string
	TLSCertPath            string
	TLSKeyPath             string
}

// Load valida la configuración. Por defecto el sistema trabaja en modo real
// estricto: no genera datos simulados ni siembra datos de demostración.
func Load() (*Config, error) {
	cfg := &Config{
		AppEnv:                 get("APP_ENV", "development"),
		AppPort:                get("APP_PORT", "8080"),
		DatabaseURL:            get("DATABASE_URL", ""),
		RedisURL:               get("REDIS_URL", ""),
		JWTPrivateKeyPath:      get("JWT_PRIVATE_KEY_PATH", "/app/certs/jwt_private.pem"),
		JWTPublicKeyPath:       get("JWT_PUBLIC_KEY_PATH", "/app/certs/jwt_public.pem"),
		AccessTTL:              getDuration("ACCESS_TOKEN_TTL", 15*time.Minute),
		RefreshTTL:             getDuration("REFRESH_TOKEN_TTL", 168*time.Hour),
		PasswordPepper:         get("PASSWORD_PEPPER", "change-this-pepper"),
		CORSOrigins:            splitList(get("CORS_ALLOWED_ORIGINS", "https://localhost")),
		RateLimitPerMinute:     getInt("RATE_LIMIT_PER_MINUTE", 120),
		LoginRateLimit:         getInt("LOGIN_RATE_LIMIT_PER_MINUTE", 10),
		MaxRequestBodyBytes:    int64(getInt("MAX_REQUEST_BODY_BYTES", 1048576)),
		LeakCheckAPIKey:        getLeakCheckKey(),
		ShodanAPIKey:           get("SHODAN_API_KEY", ""),
		VirusTotalAPIKey:       get("VIRUSTOTAL_API_KEY", ""),
		ThreatIntelTimeout:     getDuration("THREAT_INTEL_TIMEOUT", 12*time.Second),
		ThreatIntelWorkers:     getInt("THREAT_INTEL_WORKERS", 4),
		SandboxModeSetting:     strings.ToLower(get("SANDBOX_MODE", "never")),
		SeedDemoData:           getBool("SEED_DEMO_DATA", false),
		BootstrapAdminEmail:    strings.TrimSpace(get("BOOTSTRAP_ADMIN_EMAIL", "")),
		BootstrapAdminPassword: get("BOOTSTRAP_ADMIN_PASSWORD", ""),
		BootstrapAdminName:     get("BOOTSTRAP_ADMIN_NAME", "Administrador"),
		TLSCertPath:            get("TLS_CERT_PATH", "/app/certs/tls.crt"),
		TLSKeyPath:             get("TLS_KEY_PATH", "/app/certs/tls.key"),
	}

	if cfg.DatabaseURL == "" {
		return nil, fmt.Errorf("DATABASE_URL es obligatoria")
	}
	if cfg.RedisURL == "" {
		return nil, fmt.Errorf("REDIS_URL es obligatoria")
	}
	if cfg.RateLimitPerMinute <= 0 || cfg.LoginRateLimit <= 0 || cfg.ThreatIntelWorkers <= 0 {
		return nil, fmt.Errorf("los límites y el número de workers deben ser mayores a cero")
	}

	// Modo real estricto por defecto: los proveedores solo consultan sus APIs.
	// Un proveedor sin clave o con fallos devuelve error; nunca inventa datos.
	// "always" queda reservado para demos explícitas y pruebas.
	switch cfg.SandboxModeSetting {
	case "auto", "never", "false", "0", "live":
		cfg.SandboxMode = false
	case "always", "true", "1", "sandbox":
		cfg.SandboxMode = true
	default:
		return nil, fmt.Errorf("SANDBOX_MODE inválido: %s", cfg.SandboxModeSetting)
	}

	key, err := loadAESKey(cfg)
	if err != nil {
		return nil, err
	}
	cfg.AESSecret = key

	for _, path := range []string{cfg.JWTPrivateKeyPath, cfg.JWTPublicKeyPath} {
		info, err := os.Stat(path)
		if err != nil || info.Size() == 0 {
			return nil, fmt.Errorf("llave RSA no disponible en %s: ejecuta backend/certs/generate_certs.sh", path)
		}
	}

	return cfg, nil
}

// UseSandbox solo devuelve true en modo "always". La ausencia de clave ya no
// activa datos simulados: el proveedor falla de forma explícita.
func (c *Config) UseSandbox(_ string) bool {
	return c.SandboxMode
}

// SandboxFor indica si se permite generar datos simulados. Solo ocurre con
// SANDBOX_MODE=always; el resto de modos es real estricto.
func (c *Config) SandboxFor(_ string) bool {
	return c.SandboxMode
}

func loadAESKey(cfg *Config) ([]byte, error) {
	if inline := strings.TrimSpace(os.Getenv("AES_256_KEY")); inline != "" {
		decoded, err := base64.StdEncoding.DecodeString(inline)
		if err != nil {
			return nil, fmt.Errorf("AES_256_KEY no es base64 válido: %w", err)
		}
		if len(decoded) != 32 {
			return nil, fmt.Errorf("AES_256_KEY debe tener 32 bytes")
		}
		return decoded, nil
	}

	path := get("AES_KEY_PATH", "/app/certs/aes.key")
	raw, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			return nil, err
		}
		secret := make([]byte, 32)
		if _, err := rand.Read(secret); err != nil {
			return nil, err
		}
		encoded := []byte(base64.StdEncoding.EncodeToString(secret))
		if err := os.WriteFile(path, encoded, 0600); err != nil {
			return nil, err
		}
		raw = encoded
	} else if err != nil {
		return nil, err
	}

	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil {
		return nil, fmt.Errorf("AES key file no es base64 válido: %w", err)
	}
	if len(decoded) != 32 {
		return nil, fmt.Errorf("AES key file debe contener 32 bytes")
	}
	return decoded, nil
}

// getLeakCheckKey acepta la variable del wrapper oficial (LEAKCHECK_APIKEY) y
// el alias más descriptivo usado por este proyecto. La clave es opcional: sin
// ella se usa la API pública gratuita de LeakCheck.
func getLeakCheckKey() string {
	if value := get("LEAKCHECK_APIKEY", ""); value != "" {
		return value
	}
	return get("LEAKCHECK_API_KEY", "")
}

func get(key, fallback string) string {
	if value, ok := os.LookupEnv(key); ok && strings.TrimSpace(value) != "" {
		return value
	}
	return fallback
}

func getInt(key string, fallback int) int {
	value, ok := os.LookupEnv(key)
	if !ok || strings.TrimSpace(value) == "" {
		return fallback
	}
	parsed, err := strconv.Atoi(value)
	if err != nil {
		return fallback
	}
	return parsed
}

func getBool(key string, fallback bool) bool {
	value, ok := os.LookupEnv(key)
	if !ok || strings.TrimSpace(value) == "" {
		return fallback
	}
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "true", "1", "yes", "on":
		return true
	case "false", "0", "no", "off":
		return false
	default:
		return fallback
	}
}

func getDuration(key string, fallback time.Duration) time.Duration {
	value, ok := os.LookupEnv(key)
	if !ok || strings.TrimSpace(value) == "" {
		return fallback
	}
	parsed, err := time.ParseDuration(value)
	if err != nil {
		return fallback
	}
	return parsed
}

func splitList(value string) []string {
	parts := strings.Split(value, ",")
	result := make([]string, 0, len(parts))
	for _, part := range parts {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			result = append(result, trimmed)
		}
	}
	return result
}
