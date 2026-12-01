package threat_intel

//   - Email: API v3 https://haveibeenpwned.com/api/v3/breachedaccount/{email}
//   - Contraseñas: Pwned Passwords (k-anonimato) https://api.pwnedpasswords.com/range/{prefijo}
//   - Clave: HIBP_API_KEY (header hibp-api-key). Si falta o falla -> sandbox / sandbox-fallback.

import (
	"context"
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

type HIBPClient struct {
	apiKey  string
	sandbox bool
	client  *http.Client
}

type hibpBreach struct {
	Name        string `json:"Name"`
	Title       string `json:"Title"`
	BreachDate  string `json:"BreachDate"`
	PwnCount    int    `json:"PwnCount"`
	Description string `json:"Description"`
}

func NewHIBPClient(apiKey string, sandbox bool, timeout time.Duration) *HIBPClient {
	return &HIBPClient{
		apiKey:  apiKey,
		sandbox: sandbox,
		client:  &http.Client{Timeout: timeout},
	}
}

func (c *HIBPClient) Name() string { return "hibp" }

func (c *HIBPClient) Analyze(ctx context.Context, target string) (ProviderResult, error) {
	if strings.TrimSpace(target) == "" {
		return ProviderResult{}, fmt.Errorf("objetivo vacío")
	}
	if c.sandbox {
		return c.sandboxResult(target), nil
	}
	result, err := c.live(ctx, target)
	if err != nil {
		sandbox := c.sandboxResult(target)
		sandbox.Source = "sandbox-fallback"
		sandbox.Summary = FallbackSummary("hibp", err.Error())
		return sandbox, nil
	}
	return result, nil
}

func (c *HIBPClient) live(ctx context.Context, target string) (ProviderResult, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.endpoint(target), nil)
	if err != nil {
		return ProviderResult{}, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "CyberPulse/1.0 ThreatIntel")
	if c.apiKey != "" {
		req.Header.Set("hibp-api-key", c.apiKey)
	}
	response, err := c.client.Do(req)
	if err != nil {
		return ProviderResult{}, err
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, 2<<20))
	if err != nil {
		return ProviderResult{}, err
	}
	if response.StatusCode == http.StatusNotFound {
		return c.cleanResult(target), nil
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return ProviderResult{}, fmt.Errorf("HIBP respondió HTTP %d", response.StatusCode)
	}
	if strings.Contains(target, "@") {
		var breaches []hibpBreach
		if err := json.Unmarshal(body, &breaches); err != nil {
			return ProviderResult{}, err
		}
		return c.breachResult(target, breaches), nil
	}
	return c.rangeResult(target, string(body)), nil
}

func (c *HIBPClient) endpoint(target string) string {
	if strings.Contains(target, "@") {
		// La búsqueda por email pertenece a la API v3, no a Pwned Passwords.
		return "https://haveibeenpwned.com/api/v3/breachedaccount/" + url.PathEscape(target) + "?truncateResponse=false"
	}
	digest := sha1.Sum([]byte(target))
	return "https://api.pwnedpasswords.com/range/" + strings.ToUpper(hex.EncodeToString(digest[:])[:5])
}

func (c *HIBPClient) rangeResult(target string, body string) ProviderResult {
	digest := sha1.Sum([]byte(target))
	suffix := strings.ToUpper(hex.EncodeToString(digest[:])[5:])
	count := 0
	for _, line := range strings.Split(body, "\n") {
		parts := strings.Split(strings.TrimSpace(line), ":")
		if len(parts) == 2 && strings.EqualFold(parts[0], suffix) {
			count, _ = strconv.Atoi(strings.TrimSpace(parts[1]))
			break
		}
	}
	score := 5.0
	if count > 0 {
		score = 45 + mathLogCount(count)*8
		if score > 98 {
			score = 98
		}
	}
	source := "live"
	return ProviderResult{
		Provider: "hibp", Source: source, Target: MaskIndicator(target),
		Severity: SeverityFromScore(score), Score: roundScore(score),
		Summary:    fmt.Sprintf("Verificación por k-anonimato: %d coincidencias encontradas.", count),
		Confidence: 99, Indicators: []string{"sha1-prefix"},
		Raw: map[string]any{"matches": count, "mode": "k-anonymity"},
		Findings: []FindingDraft{{
			Severity:    SeverityFromScore(score),
			Title:       "Coincidencia en base de credenciales comprometidas",
			Description: fmt.Sprintf("El objetivo presenta %d coincidencias en el servicio de verificación de HIBP.", count),
			Score:       roundScore(score),
			Evidence:    map[string]any{"matches": count, "mode": "k-anonymity"},
		}},
	}
}

func (c *HIBPClient) breachResult(target string, breaches []hibpBreach) ProviderResult {
	score := 5.0
	breachNames := make([]string, 0, len(breaches))
	for _, breach := range breaches {
		breachNames = append(breachNames, breach.Name)
		if breach.PwnCount > 5000000 {
			score += 35
		} else if breach.PwnCount > 500000 {
			score += 22
		} else {
			score += 12
		}
	}
	if score > 98 {
		score = 98
	}
	description := "No se encontraron filtraciones asociadas a la cuenta."
	if len(breaches) > 0 {
		description = fmt.Sprintf("La cuenta aparece en %d filtraciones conocidas.", len(breaches))
	}
	return ProviderResult{
		Provider: "hibp", Source: "live", Target: MaskIndicator(target),
		Severity: SeverityFromScore(score), Score: roundScore(score),
		Summary: description, Confidence: 96, Indicators: breachNames,
		Raw: map[string]any{"breaches": breachNames},
		Findings: []FindingDraft{{
			Severity:    SeverityFromScore(score),
			Title:       "Exposición de credencial corporativa",
			Description: description, Score: roundScore(score),
			Evidence: map[string]any{"breaches": breachNames},
		}},
	}
}

func (c *HIBPClient) cleanResult(target string) ProviderResult {
	return ProviderResult{
		Provider: "hibp", Source: "live", Target: MaskIndicator(target),
		Severity: "info", Score: 2, Summary: "Sin exposición conocida.",
		Confidence: 99, Indicators: []string{}, Raw: map[string]any{"matches": 0},
		Findings: []FindingDraft{},
	}
}

func (c *HIBPClient) sandboxResult(target string) ProviderResult {
	score := DeterministicScore(target+"hibp-sandbox", 25, 96)
	breaches := []string{"ExampleBreach-2024", "CredentialsDump-2025", "LegacyForum-2019"}
	selected := DeterministicPick(target+"hibp-breach", breaches)
	count := int(score*18500) + 120000
	return ProviderResult{
		Provider: "hibp", Source: "sandbox", Target: MaskIndicator(target),
		Severity: SeverityFromScore(score), Score: roundScore(score),
		Summary:    fmt.Sprintf("Sandbox determinístico: cuenta presente en %s con %d registros.", selected, count),
		Confidence: 82, Indicators: []string{selected},
		Raw: map[string]any{"breach": selected, "records": count, "mode": "sandbox"},
		Findings: []FindingDraft{{
			Severity:    SeverityFromScore(score),
			Title:       "Posible credencial comprometida (sandbox)",
			Description: fmt.Sprintf("El modo sandbox correlacionó el objetivo con la filtración %s.", selected),
			Score:       roundScore(score),
			Evidence:    map[string]any{"breach": selected, "records": count, "mode": "sandbox"},
		}},
	}
}

func mathLogCount(count int) float64 {
	if count <= 1 {
		return 0
	}
	value := 0.0
	for n := count; n > 1; n /= 10 {
		value++
	}
	return value
}

func roundScore(value float64) float64 {
	return float64(int(value*100+0.5)) / 100
}
