package database

import (
	"bytes"
	"testing"

	"cyberpulse/backend/internal/crypto"
)

func TestPrepareAssetValueEncryptsCredentials(t *testing.T) {
	aes, err := crypto.NewAESGCM(bytes.Repeat([]byte{0x2a}, 32))
	if err != nil {
		t.Fatal(err)
	}

	value, encrypted, err := prepareAssetValue(aes, "credential", "SuperSecret!2026")
	if err != nil {
		t.Fatal(err)
	}
	if encrypted == nil {
		t.Fatal("la credencial no fue cifrada")
	}
	if value == "SuperSecret!2026" {
		t.Fatal("el valor en texto plano fue persistido")
	}
	plaintext, err := aes.Decrypt(*encrypted)
	if err != nil {
		t.Fatal(err)
	}
	if plaintext != "SuperSecret!2026" {
		t.Fatalf("descifrado inesperado: %q", plaintext)
	}
}

func TestPrepareAssetValueLeavesIndicatorsReadable(t *testing.T) {
	value, encrypted, err := prepareAssetValue(nil, "domain", "cyberpulse.local")
	if err != nil {
		t.Fatal(err)
	}
	if encrypted != nil || value != "cyberpulse.local" {
		t.Fatalf("dominio alterado: value=%q encrypted=%v", value, encrypted)
	}
}

func TestPrepareAssetValueRequiresAES(t *testing.T) {
	if _, _, err := prepareAssetValue(nil, "credential", "secret"); err == nil {
		t.Fatal("se aceptó una credencial sin cifrado AES configurado")
	}
}
