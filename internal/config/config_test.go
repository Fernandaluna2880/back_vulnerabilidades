package config

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
)

func prepareEnvironment(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	private := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	publicDER, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	public := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: publicDER})
	if err := os.WriteFile(filepath.Join(dir, "private.pem"), private, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "public.pem"), public, 0600); err != nil {
		t.Fatal(err)
	}

	t.Setenv("DATABASE_URL", "postgresql://user:pass@localhost:5432/cyberpulse?sslmode=disable")
	t.Setenv("REDIS_URL", "redis://localhost:6379/0")
	t.Setenv("AES_256_KEY", base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x11}, 32)))
	t.Setenv("JWT_PRIVATE_KEY_PATH", filepath.Join(dir, "private.pem"))
	t.Setenv("JWT_PUBLIC_KEY_PATH", filepath.Join(dir, "public.pem"))
	t.Setenv("SANDBOX_MODE", "auto")
	t.Setenv("LEAKCHECK_API_KEY", "")
	t.Setenv("SHODAN_API_KEY", "")
	t.Setenv("VIRUSTOTAL_API_KEY", "")
}

func TestLoadEnablesSandboxWhenKeysAreMissing(t *testing.T) {
	prepareEnvironment(t)
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.SandboxMode || !cfg.UseSandbox("") {
		t.Fatal("sandbox automático no activado sin claves externas")
	}
}

func TestLoadUsesProvidersWhenAllKeysExist(t *testing.T) {
	prepareEnvironment(t)
	t.Setenv("LEAKCHECK_API_KEY", "leakcheck")
	t.Setenv("SHODAN_API_KEY", "shodan")
	t.Setenv("VIRUSTOTAL_API_KEY", "vt")
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.SandboxMode || cfg.SandboxFor("leakcheck") || cfg.UseSandbox("shodan") {
		t.Fatal("sandbox activado a pesar de tener todas las claves")
	}
}

func TestLoadNeverModeAllowsPartialProviders(t *testing.T) {
	prepareEnvironment(t)
	t.Setenv("SANDBOX_MODE", "never")
	t.Setenv("SHODAN_API_KEY", "shodan")
	t.Setenv("VIRUSTOTAL_API_KEY", "vt")
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.SandboxMode {
		t.Fatal("SANDBOX_MODE=never activó el sandbox global")
	}
	if cfg.UseSandbox("shodan") || cfg.UseSandbox("vt") {
		t.Fatal("proveedores con clave deberían usar datos reales")
	}
	if !cfg.UseSandbox("") {
		t.Fatal("el proveedor sin clave debería usar sandbox individual")
	}
	if cfg.SandboxFor("leakcheck") {
		t.Fatal("LeakCheck usa API pública: no debe caer en sandbox")
	}
}

func TestLoadAutoUsesLiveLeakCheckWithoutKeys(t *testing.T) {
	prepareEnvironment(t)
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.SandboxMode {
		t.Fatal("el modo auto debería simular proveedores con clave faltante")
	}
	if cfg.SandboxFor("leakcheck") || cfg.SandboxFor("hibp") {
		t.Fatal("LeakCheck público debe consultar datos reales sin clave")
	}
	if !cfg.SandboxFor("shodan") {
		t.Fatal("Shodan sin clave debería usar sandbox")
	}
}

func TestLoadNeverModeWorksWithoutKeysForPublicLeakCheck(t *testing.T) {
	prepareEnvironment(t)
	t.Setenv("SANDBOX_MODE", "never")
	if _, err := Load(); err != nil {
		t.Fatalf("LeakCheck público debería permitir modo never sin claves: %v", err)
	}
}

func TestLoadRejectsInvalidConfiguration(t *testing.T) {
	prepareEnvironment(t)
	t.Setenv("SANDBOX_MODE", "invalid")
	if _, err := Load(); err == nil {
		t.Fatal("se aceptó SANDBOX_MODE inválido")
	}

	prepareEnvironment(t)
	t.Setenv("AES_256_KEY", "not-base64")
	if _, err := Load(); err == nil {
		t.Fatal("se aceptó una clave AES inválida")
	}
}
