package crypto

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"
)

func TestAESGCMRoundTrip(t *testing.T) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	cipher, err := NewAESGCM(key)
	if err != nil {
		t.Fatal(err)
	}
	encrypted, err := cipher.Encrypt("credencial-sensible")
	if err != nil {
		t.Fatal(err)
	}
	if encrypted == "credencial-sensible" {
		t.Fatal("el texto no fue cifrado")
	}
	decrypted, err := cipher.Decrypt(encrypted)
	if err != nil {
		t.Fatal(err)
	}
	if decrypted != "credencial-sensible" {
		t.Fatalf("esperaba texto original, obtuvo %q", decrypted)
	}
}

func TestAESGCMRejectsInvalidPayload(t *testing.T) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	cipher, err := NewAESGCM(key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cipher.Decrypt("texto-plano"); err == nil {
		t.Fatal("esperaba error por formato inválido")
	}
}

func TestPasswordHashAndVerify(t *testing.T) {
	hash, err := HashPassword("Strong!Pass2026", "pepper")
	if err != nil {
		t.Fatal(err)
	}
	if !VerifyPassword("Strong!Pass2026", "pepper", hash) {
		t.Fatal("la contraseña correcta no fue verificada")
	}
	if VerifyPassword("Wrong!Pass2026", "pepper", hash) {
		t.Fatal("una contraseña incorrecta fue aceptada")
	}
	if VerifyPassword("Strong!Pass2026", "otro-pepper", hash) {
		t.Fatal("un pepper incorrecto fue aceptado")
	}
}

func TestJWTIssueAndParse(t *testing.T) {
	manager := testJWTManager(t)
	issued, err := manager.IssueAccess("user-123", "analyst@cyberpulse.local", "analyst", "family-1")
	if err != nil {
		t.Fatal(err)
	}
	claims, err := manager.ParseAccess(issued.Token)
	if err != nil {
		t.Fatal(err)
	}
	if claims.Subject != "user-123" || claims.Email != "analyst@cyberpulse.local" || claims.Role != "analyst" {
		t.Fatalf("claims inesperados: %+v", claims)
	}
	if claims.ID != issued.JTI || claims.FamilyID != "family-1" {
		t.Fatal("JTI o familia incorrectos")
	}
	if claims.ExpiresAt == nil || !claims.ExpiresAt.Time.After(time.Now()) {
		t.Fatal("expiración inválida")
	}
}

func TestJWTRejectsMFAChallengeAsAccess(t *testing.T) {
	manager := testJWTManager(t)
	challenge, err := manager.IssueMFAChallenge("user-123", "analyst@cyberpulse.local")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := manager.ParseAccess(challenge); err == nil {
		t.Fatal("un challenge MFA fue aceptado como access token")
	}
	claims, err := manager.ParseMFAChallenge(challenge)
	if err != nil {
		t.Fatal(err)
	}
	if claims.Type != "mfa" {
		t.Fatalf("tipo inesperado: %s", claims.Type)
	}
}

func TestTOTPValidate(t *testing.T) {
	config, secret, qr, err := GenerateTOTP("CyberPulse", "analyst@cyberpulse.local")
	if err != nil {
		t.Fatal(err)
	}
	if len(secret) < 16 || len(qr) < 100 {
		t.Fatal("secreto o QR inválidos")
	}
	now := time.Now()
	code, err := totp.GenerateCode(secret, now)
	if err != nil {
		t.Fatal(err)
	}
	if !ValidateTOTP(secret, code, now) {
		t.Fatal("código TOTP válido rechazado")
	}
	invalidCode := "000000"
	if code == invalidCode {
		invalidCode = "111111"
	}
	if ValidateTOTP(secret, invalidCode, now) {
		t.Fatal("código TOTP incorrecto aceptado")
	}
	if ValidateTOTP("", code, now) {
		t.Fatal("secreto vacío aceptado")
	}
	if config.ProvisioningURI() == "" {
		t.Fatal("URI de provisión vacía")
	}
}

func testJWTManager(t *testing.T) *JWTManager {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	privatePEM := pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(key),
	})
	publicDER, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	publicPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: publicDER})
	dir := t.TempDir()
	privatePath := filepath.Join(dir, "jwt_private.pem")
	publicPath := filepath.Join(dir, "jwt_public.pem")
	if err := os.WriteFile(privatePath, privatePEM, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(publicPath, publicPEM, 0600); err != nil {
		t.Fatal(err)
	}
	manager, err := NewJWTManager(privatePath, publicPath, 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	return manager
}
