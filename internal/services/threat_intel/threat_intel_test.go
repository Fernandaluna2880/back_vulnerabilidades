package threat_intel

import (
	"context"
	"net/http"
	"net/http/httptest"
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
			name: "leakcheck",
			analyze: func(ctx context.Context, target string) (ProviderResult, error) {
				return NewLeakCheckClient("", true, time.Second).Analyze(ctx, target)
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
			return NewLeakCheckClient("", true, time.Second).Analyze(ctx, target)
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

func TestLeakCheckPublicEndpointUsesCheckParameter(t *testing.T) {
	client := NewLeakCheckClient("", false, time.Second)
	endpoint := client.publicEndpoint(normalizePublicQuery("user@example.com"))
	if endpoint != "https://leakcheck.io/api/public?check=user%40example.com" {
		t.Fatalf("endpoint público inesperado: %q", endpoint)
	}
}

func TestLeakCheckPublicResultExtractsSourcesAndFields(t *testing.T) {
	client := NewLeakCheckClient("", false, time.Second)
	payload := leakCheckPublicResponse{
		Success: true,
		Found:   3,
		Fields:  []string{"username", "first_name", "address"},
		Sources: []struct {
			Name string `json:"name"`
			Date string `json:"date"`
		}{
			{Name: "Evony.com", Date: "2016-07"},
			{Name: "Zynga.com", Date: "2019-09"},
		},
	}

	result := client.publicResult("user@example.com", payload)
	if result.Provider != "leakcheck" || result.Source != "live" {
		t.Fatalf("proveedor/origen inesperados: %+v", result)
	}
	if result.Score <= 40 || result.Severity == "info" {
		t.Fatalf("score o severidad incoherentes: %+v", result)
	}
	if len(result.Indicators) != 2 || !strings.Contains(result.Indicators[0], "Evony.com") {
		t.Fatalf("fuentes no extraídas: %+v", result.Indicators)
	}
	if len(result.Findings) != 1 {
		t.Fatalf("esperaba un hallazgo, obtuve %d", len(result.Findings))
	}
	if _, ok := result.Raw["mode"]; !ok {
		t.Fatal("falta el modo en raw")
	}
}

func TestLeakCheckCleanResultIsLowRisk(t *testing.T) {
	client := NewLeakCheckClient("", false, time.Second)
	result := client.publicResult("user@example.com", leakCheckPublicResponse{Success: true, Found: 0})
	if result.Score > 10 || result.Severity != "info" || len(result.Findings) != 0 {
		t.Fatalf("resultado limpio inesperado: %+v", result)
	}
}

func TestLeakCheckPublicNotFoundIsClean(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"success":false,"error":"Not found"}`))
	}))
	defer server.Close()

	client := NewLeakCheckClient("", false, time.Second)
	client.publicBaseURL = server.URL + "/api/public"
	result, err := client.Analyze(context.Background(), "nobody@example.com")
	if err != nil {
		t.Fatalf("Not found no debería ser un error: %v", err)
	}
	if result.Source != "live" || result.Severity != "info" || result.Score > 10 || len(result.Findings) != 0 {
		t.Fatalf("resultado limpio inesperado: %+v", result)
	}
}

func TestLeakCheckProNotFoundIsClean(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"success":false,"error":"Not found"}`))
	}))
	defer server.Close()

	client := NewLeakCheckClient("test-key", false, time.Second)
	client.proBaseURL = server.URL + "/api/v2/query"
	result, err := client.Analyze(context.Background(), "nobody@example.com")
	if err != nil {
		t.Fatalf("Not found no debería ser un error: %v", err)
	}
	if result.Source != "live" || result.Severity != "info" || len(result.Findings) != 0 {
		t.Fatalf("resultado limpio inesperado: %+v", result)
	}
}

func TestLeakCheckUnexpectedErrorStillFails(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"success":false,"error":"quota exceeded"}`))
	}))
	defer server.Close()

	client := NewLeakCheckClient("", false, time.Second)
	client.publicBaseURL = server.URL + "/api/public"
	if _, err := client.Analyze(context.Background(), "user@example.com"); err == nil {
		t.Fatal("un error real de LeakCheck debería seguir fallando")
	}
}

func TestFallbackPreservesSourceAndSummary(t *testing.T) {
	client := NewLeakCheckClient("", true, time.Millisecond)
	result := client.sandboxResult("user@example.com")
	result.Source = "sandbox-fallback"
	result.Summary = FallbackSummary("leakcheck", "timeout")
	if !strings.Contains(result.Source, "fallback") || !strings.Contains(result.Summary, "LEAKCHECK") {
		t.Fatalf("trazabilidad de fallback perdida: %+v", result)
	}
}

func TestStrictProvidersFailWithoutKey(t *testing.T) {
	ctx := context.Background()
	if _, err := NewShodanClient("", false, time.Second).Analyze(ctx, "example.com"); err == nil {
		t.Fatal("Shodan sin clave debería devolver error en modo real")
	}
	if _, err := NewVirusTotalClient("", false, time.Second).Analyze(ctx, "example.com"); err == nil {
		t.Fatal("VirusTotal sin clave debería devolver error en modo real")
	}
}

func TestDerivedConfidenceGrowsWithEvidence(t *testing.T) {
	low := DerivedConfidence(80, 1)
	high := DerivedConfidence(80, 10, 10)
	if low >= high {
		t.Fatalf("la confianza debería crecer con la evidencia: low=%f high=%f", low, high)
	}
	if high > 99 {
		t.Fatalf("la confianza debe quedar en 0-99: %f", high)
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
