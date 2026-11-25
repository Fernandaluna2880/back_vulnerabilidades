package threat_intel

import (
	"context"
	"crypto/sha1"
	"encoding/hex"
	"strings"
	"testing"
	"time"
)

func TestSandboxProvidersAreDeterministic(t *testing.T) {
	ctx := context.Background()
	clients := []struct {
		name    string
		analyze func(context.Context, string) (ProviderResult, error)
	}{
		{
			name: "hibp",
			analyze: func(ctx context.Context, target string) (ProviderResult, error) {
				return NewHIBPClient("", true, time.Second).Analyze(ctx, target)
			},
		},
		{
			name: "shodan",
			analyze: func(ctx context.Context, target string) (ProviderResult, error) {
				return NewShodanClient("", true, time.Second).Analyze(ctx, target)
			},
		},
		{
			name: "virustotal",
			analyze: func(ctx context.Context, target string) (ProviderResult, error) {
				return NewVirusTotalClient("", true, time.Second).Analyze(ctx, target)
			},
		},
	}

	for _, client := range clients {
		first, err := client.analyze(ctx, "example.com")
		if err != nil {
			t.Fatalf("%s: %v", client.name, err)
		}
		second, err := client.analyze(ctx, "example.com")
		if err != nil {
			t.Fatalf("%s: %v", client.name, err)
		}
		if first.Provider != client.name || !strings.HasPrefix(first.Source, "sandbox") {
			t.Fatalf("%s: proveedor u origen inesperados: %+v", client.name, first)
		}
		if first.Target == "" {
			t.Fatalf("%s: objetivo vacío en el resultado", client.name)
		}
		if first.Score != second.Score || first.Summary != second.Summary || first.Severity != second.Severity {
			t.Fatalf("%s: resultado sandbox no determinístico", client.name)
		}
		if first.Score < 0 || first.Score > 100 {
			t.Fatalf("%s: score fuera de rango: %f", client.name, first.Score)
		}
	}
}

func TestSandboxRejectsEmptyTarget(t *testing.T) {
	ctx := context.Background()
	clients := []func(context.Context, string) (ProviderResult, error){
		func(ctx context.Context, target string) (ProviderResult, error) {
			return NewHIBPClient("", true, time.Second).Analyze(ctx, target)
		},
		func(ctx context.Context, target string) (ProviderResult, error) {
			return NewShodanClient("", true, time.Second).Analyze(ctx, target)
		},
		func(ctx context.Context, target string) (ProviderResult, error) {
			return NewVirusTotalClient("", true, time.Second).Analyze(ctx, target)
		},
	}
	for index, analyze := range clients {
		if _, err := analyze(ctx, "   "); err == nil {
			t.Fatalf("cliente %d aceptó un objetivo vacío", index)
		}
	}
}

func TestHIBPEmailUsesV3BreachedAccountEndpoint(t *testing.T) {
	client := NewHIBPClient("key", false, time.Second)
	endpoint := client.endpoint("user@example.com")
	if !strings.HasPrefix(endpoint, "https://haveibeenpwned.com/api/v3/breachedaccount/") {
		t.Fatalf("endpoint de email incorrecto: %q", endpoint)
	}
	if !strings.Contains(endpoint, "truncateResponse=false") {
		t.Fatalf("faltan parámetros en el endpoint: %q", endpoint)
	}
}

func TestHIBPRangeUsesKAnonymitySuffix(t *testing.T) {
	target := "correct horse battery staple"
	digest := sha1.Sum([]byte(target))
	complete := hex.EncodeToString(digest[:])
	prefix := strings.ToUpper(complete[:5])
	suffix := strings.ToUpper(complete[5:])

	client := NewHIBPClient("", true, time.Second)
	if endpoint := client.endpoint(target); !strings.HasSuffix(endpoint, "/range/"+prefix) {
		t.Fatalf("prefijo HIBP inesperado: %q", endpoint)
	}

	body := "00000:1\r\n" + suffix + ":123456\r\nFFFFF:7\r\n"
	result := client.rangeResult(target, body)
	if matches, ok := result.Raw["matches"].(int); !ok || matches != 123456 {
		t.Fatalf("k-anonimato no correlacionó el sufijo: %+v", result.Raw)
	}
	if result.Score <= 45 {
		t.Fatalf("score inesperado para una coincidencia real: %f", result.Score)
	}
}

func TestFallbackPreservesSourceAndSummary(t *testing.T) {
	client := NewHIBPClient("", true, time.Millisecond)
	result := client.sandboxResult("user@example.com")
	result.Source = "sandbox-fallback"
	result.Summary = FallbackSummary("hibp", "timeout")
	if !strings.Contains(result.Source, "fallback") || !strings.Contains(result.Summary, "HIBP") {
		t.Fatalf("trazabilidad de fallback perdida: %+v", result)
	}
}

func TestDeterministicHelpers(t *testing.T) {
	score := DeterministicScore("cyberpulse", 0, 100)
	if score < 0 || score > 100 {
		t.Fatalf("score fuera de rango: %f", score)
	}
	if DeterministicScore("cyberpulse", 0, 100) != score {
		t.Fatal("DeterministicScore no es determinístico")
	}
	if DeterministicPick("cyberpulse", nil) != "" {
		t.Fatal("DeterministicPick debería devolver cadena vacía")
	}
	indices := DeterministicIndices("cyberpulse", 5, 3)
	if len(indices) != 3 {
		t.Fatalf("esperaba 3 índices, obtuvo %d", len(indices))
	}
	if MaskIndicator("credencial") != "cr******al" {
		t.Fatalf("enmascaramiento inesperado: %q", MaskIndicator("credencial"))
	}
	if SeverityFromScore(90) != "critical" || SeverityFromScore(70) != "high" || SeverityFromScore(50) != "medium" || SeverityFromScore(25) != "low" || SeverityFromScore(5) != "info" {
		t.Fatal("SeverityFromScore devolvió un valor incorrecto")
	}
}
