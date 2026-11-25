package models

import "testing"

func TestNewValidator(t *testing.T) {
	validate, err := NewValidator()
	if err != nil {
		t.Fatal(err)
	}

	valid := RegisterRequest{
		Email:    "analyst@cyberpulse.local",
		Password: "Strong!Pass2026",
		FullName: "Ana Sánchez",
		Role:     RoleAnalyst,
	}
	if err := validate.Struct(valid); err != nil {
		t.Fatalf("solicitud válida rechazada: %v", err)
	}

	invalid := RegisterRequest{
		Email:    "correo-invalido",
		Password: "corta",
		FullName: "A",
		Role:     Role("hacker"),
	}
	if err := validate.Struct(invalid); err == nil {
		t.Fatal("solicitud inválida aceptada")
	}
}

func TestUUIDValidation(t *testing.T) {
	validate, err := NewValidator()
	if err != nil {
		t.Fatal(err)
	}

	valid := IncidentCreateRequest{
		Title:       "Incidente de prueba",
		Description: "Descripción suficientemente larga",
		Severity:    "high",
		AssetID:     "3fb1ab3c-1d4d-4c4d-9c67-4c9ad4f2a5ef",
	}
	if err := validate.Struct(valid); err != nil {
		t.Fatalf("UUID válido rechazado: %v", err)
	}

	invalid := valid
	invalid.AssetID = "no-es-un-uuid"
	if err := validate.Struct(invalid); err == nil {
		t.Fatal("UUID inválido aceptado")
	}
}

func TestMaskValue(t *testing.T) {
	cases := map[string]string{
		"abc":           "****",
		"abcd":          "****",
		"abcde":         "ab****de",
		"credencial123": "cred****l123",
	}
	for input, expected := range cases {
		if actual := MaskValue(input); actual != expected {
			t.Errorf("MaskValue(%q) = %q, esperaba %q", input, actual, expected)
		}
	}
}
