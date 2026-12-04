package threat_intel

//   - API real: https://api.shodan.io/shodan/host/{target}?key=...
//   - Clave: SHODAN_API_KEY en .env. Si falta o falla -> error (sin datos simulados).

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type ShodanClient struct {
	apiKey  string
	sandbox bool
	client  *http.Client
}

type shodanResponse struct {
	Ports      []int    `json:"ports"`
	Tags       []string `json:"tags"`
	Vulns      []string `json:"vulns"`
	LastUpdate string   `json:"last_update"`
	Hostnames  []string `json:"hostnames"`
	Data       []struct {
		Port    int    `json:"port"`
		Product string `json:"product"`
		Version string `json:"version"`
	} `json:"data"`
}

func NewShodanClient(apiKey string, sandbox bool, timeout time.Duration) *ShodanClient {
	return &ShodanClient{apiKey: apiKey, sandbox: sandbox, client: &http.Client{Timeout: timeout}}
}

func (c *ShodanClient) Name() string { return "shodan" }

func (c *ShodanClient) Analyze(ctx context.Context, target string) (ProviderResult, error) {
	if strings.TrimSpace(target) == "" {
		return ProviderResult{}, fmt.Errorf("objetivo vacío")
	}
	if c.sandbox {
		return c.sandboxResult(target), nil
	}
	if c.apiKey == "" {
		return ProviderResult{}, fmt.Errorf("SHODAN_API_KEY no configurada: no se generan datos simulados")
	}
	// Modo real estricto: los fallos se propagan en lugar de inventar resultados.
	return c.live(ctx, target)
}

func (c *ShodanClient) live(ctx context.Context, target string) (ProviderResult, error) {
	endpoint := "https://api.shodan.io/shodan/host/" + url.PathEscape(target) + "?key=" + url.QueryEscape(c.apiKey)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return ProviderResult{}, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "CyberPulse/1.0 ThreatIntel")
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
		return ProviderResult{}, fmt.Errorf("Shodan respondió HTTP %d", response.StatusCode)
	}
	var parsed shodanResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return ProviderResult{}, err
	}
	return c.buildResult(target, parsed.Ports, parsed.Vulns, parsed.Tags, parsed.LastUpdate, "live"), nil
}

func (c *ShodanClient) buildResult(target string, ports []int, vulns, tags []string, lastUpdate, source string) ProviderResult {
	score := 8.0
	criticalPorts := map[int]float64{22: 18, 23: 26, 3389: 38, 3306: 32, 5432: 30, 9200: 28, 6379: 26, 27017: 28}
	for _, port := range ports {
		if weight, exists := criticalPorts[port]; exists {
			score += weight
		} else {
			score += 6
		}
	}
	score += float64(len(vulns)) * 12
	if score > 99 {
		score = 99
	}
	indicators := make([]string, 0, len(ports)+len(vulns))
	for _, port := range ports {
		indicators = append(indicators, fmt.Sprintf("tcp/%d", port))
	}
	indicators = append(indicators, vulns...)
	// La confianza crece con cada puerto y vulnerabilidad realmente reportados.
	confidence := DerivedConfidence(80, float64(len(ports))*1.5, float64(len(vulns))*3)
	return ProviderResult{
		Provider: "shodan", Source: source, Target: target,
		Severity: SeverityFromScore(score), Score: roundScore(score),
		Summary:    fmt.Sprintf("Superficie expuesta: %d puertos y %d vulnerabilidades reportadas.", len(ports), len(vulns)),
		Confidence: confidence, Indicators: indicators,
		Raw: map[string]any{"ports": ports, "vulnerabilities": vulns, "tags": tags, "last_update": lastUpdate},
		Findings: []FindingDraft{{
			Severity:    SeverityFromScore(score),
			Title:       "Servicios expuestos a Internet",
			Description: fmt.Sprintf("Se detectaron %d servicios abiertos y %d vulnerabilidades asociadas.", len(ports), len(vulns)),
			CVE:         firstValue(vulns), Score: roundScore(score),
			Evidence: map[string]any{"ports": ports, "vulnerabilities": vulns, "tags": tags},
		}},
	}
}

func (c *ShodanClient) cleanResult(target string) ProviderResult {
	return ProviderResult{
		Provider: "shodan", Source: "live", Target: target, Severity: "info", Score: 3,
		Summary: "Sin superficie expuesta indexada.", Confidence: 90,
		Indicators: []string{}, Raw: map[string]any{"ports": []int{}}, Findings: []FindingDraft{},
	}
}

func (c *ShodanClient) sandboxResult(target string) ProviderResult {
	score := DeterministicScore(target+"shodan-sandbox", 20, 97)
	basePorts := []int{22, 80, 443, 3389, 3306, 5432, 6379, 9200}
	indices := DeterministicIndices(target+"ports", 3, len(basePorts))
	ports := make([]int, 0, len(indices))
	for _, index := range indices {
		ports = append(ports, basePorts[index])
	}
	vulns := []string{}
	if score >= 55 {
		vulns = append(vulns, DeterministicPick(target+"cve", []string{"CVE-2024-21412", "CVE-2024-0727", "CVE-2023-44487"}))
	}
	tags := []string{"sandbox", "internet-facing"}
	mode := "sandbox"
	if net.ParseIP(target) == nil {
		mode = "sandbox-hostname"
	}
	result := c.buildResult(target, ports, vulns, tags, time.Now().UTC().Format(time.RFC3339), mode)
	result.Summary = fmt.Sprintf("Sandbox determinístico: %d puertos simulados, %d vulnerabilidades simuladas.", len(ports), len(vulns))
	return result
}

func firstValue(values []string) string {
	if len(values) == 0 {
		return ""
	}
	return values[0]
}
