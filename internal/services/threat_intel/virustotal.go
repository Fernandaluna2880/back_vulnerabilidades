package threat_intel

// [MODIFICADO - VIRUSTOTAL] Reputación de URLs, IPs y dominios.
//   - API real: https://www.virustotal.com/api/v3/{urls|ip_addresses|domains}/{id}
//   - Clave: VIRUSTOTAL_API_KEY en .env (header x-apikey). Si falta o falla -> error (sin datos simulados).

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type VirusTotalClient struct {
	apiKey  string
	sandbox bool
	client  *http.Client
}

type vtResponse struct {
	Data struct {
		ID         string `json:"id"`
		Attributes struct {
			LastAnalysisStats struct {
				Malicious  int `json:"malicious"`
				Suspicious int `json:"suspicious"`
				Harmless   int `json:"harmless"`
				Undetected int `json:"undetected"`
			} `json:"last_analysis_stats"`
			Reputation       int               `json:"reputation"`
			Categories       map[string]string `json:"categories"`
			LastAnalysisDate int64             `json:"last_analysis_date"`
		} `json:"attributes"`
	} `json:"data"`
}

func NewVirusTotalClient(apiKey string, sandbox bool, timeout time.Duration) *VirusTotalClient {
	return &VirusTotalClient{apiKey: apiKey, sandbox: sandbox, client: &http.Client{Timeout: timeout}}
}

func (c *VirusTotalClient) Name() string { return "virustotal" }

func (c *VirusTotalClient) Analyze(ctx context.Context, target string) (ProviderResult, error) {
	if strings.TrimSpace(target) == "" {
		return ProviderResult{}, fmt.Errorf("objetivo vacío")
	}
	if c.sandbox {
		return c.sandboxResult(target), nil
	}
	if c.apiKey == "" {
		return ProviderResult{}, fmt.Errorf("VIRUSTOTAL_API_KEY no configurada: no se generan datos simulados")
	}
	// Modo real estricto: los fallos se propagan en lugar de inventar resultados.
	return c.live(ctx, target)
}

func (c *VirusTotalClient) live(ctx context.Context, target string) (ProviderResult, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.endpoint(target), nil)
	if err != nil {
		return ProviderResult{}, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "CyberPulse/1.0 ThreatIntel")
	req.Header.Set("x-apikey", c.apiKey)
	response, err := c.client.Do(req)
	if err != nil {
		return ProviderResult{}, err
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, 4<<20))
	if err != nil {
		return ProviderResult{}, err
	}
	if response.StatusCode == http.StatusNotFound {
		return c.cleanResult(target), nil
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return ProviderResult{}, fmt.Errorf("VirusTotal respondió HTTP %d", response.StatusCode)
	}
	var parsed vtResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return ProviderResult{}, err
	}
	stats := parsed.Data.Attributes.LastAnalysisStats
	return c.buildResult(target, stats.Malicious, stats.Suspicious, stats.Harmless, stats.Undetected,
		parsed.Data.Attributes.Reputation, "live"), nil
}

func (c *VirusTotalClient) endpoint(target string) string {
	if strings.HasPrefix(target, "http://") || strings.HasPrefix(target, "https://") {
		id := base64.RawURLEncoding.EncodeToString([]byte(target))
		return "https://www.virustotal.com/api/v3/urls/" + id
	}
	if net.ParseIP(target) != nil {
		return "https://www.virustotal.com/api/v3/ip_addresses/" + url.PathEscape(target)
	}
	return "https://www.virustotal.com/api/v3/domains/" + url.PathEscape(target)
}

func (c *VirusTotalClient) buildResult(target string, malicious, suspicious, harmless, undetected, reputation int, source string) ProviderResult {
	score := float64(malicious)*9 + float64(suspicious)*4
	if reputation < 0 {
		score += float64(-reputation) * 0.4
	}
	if score > 99 {
		score = 99
	}
	indicators := []string{}
	if malicious > 0 {
		indicators = append(indicators, "malicious-detections")
	}
	if suspicious > 0 {
		indicators = append(indicators, "suspicious-detections")
	}
	description := fmt.Sprintf("Reputación analizada: %d motores maliciosos, %d sospechosos, %d limpios.", malicious, suspicious, harmless)
	// La confianza se basa en cuántos motores aportaron evidencia y en el
	// tamaño de la muestra analizada.
	confidence := DerivedConfidence(80, float64(malicious)*4, float64(suspicious)*2, float64(harmless)/20)
	return ProviderResult{
		Provider: "virustotal", Source: source, Target: target,
		Severity: SeverityFromScore(score), Score: roundScore(score),
		Summary: description, Confidence: confidence, Indicators: indicators,
		Raw: map[string]any{
			"malicious": malicious, "suspicious": suspicious, "harmless": harmless,
			"undetected": undetected, "reputation": reputation,
		},
		Findings: []FindingDraft{{
			Severity:    SeverityFromScore(score),
			Title:       "Evaluación reputacional desfavorable",
			Description: description, Score: roundScore(score),
			Evidence: map[string]any{"malicious": malicious, "suspicious": suspicious, "reputation": reputation},
		}},
	}
}

func (c *VirusTotalClient) cleanResult(target string) ProviderResult {
	return ProviderResult{
		Provider: "virustotal", Source: "live", Target: target, Severity: "info", Score: 2,
		Summary: "Indicador no presente en la base de VirusTotal.", Confidence: 88,
		Indicators: []string{}, Raw: map[string]any{"malicious": 0}, Findings: []FindingDraft{},
	}
}

func (c *VirusTotalClient) sandboxResult(target string) ProviderResult {
	score := DeterministicScore(target+"vt-sandbox", 8, 94)
	malicious := int(score / 9)
	suspicious := int(score / 17)
	harmless := 55 + int(score/4)
	undetected := 12 + int(score/10)
	reputation := int(score/8) - 6
	result := c.buildResult(target, malicious, suspicious, harmless, undetected, reputation, "sandbox")
	result.Summary = fmt.Sprintf("Sandbox determinístico: %d detecciones maliciosas y %d sospechosas.", malicious, suspicious)
	return result
}
