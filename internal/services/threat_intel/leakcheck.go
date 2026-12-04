package threat_intel

// LeakCheck reemplaza HIBP como proveedor de verificación de credenciales filtradas.
//   - API pública (sin clave): https://leakcheck.io/api/public?check={query}
//     Devuelve fuentes y tipos de datos expuestos, nunca los valores. Gratis.
//   - API Pro v2 (con clave): https://leakcheck.io/api/v2/query/{query}
//     Devuelve registros completos. Requiere LEAKCHECK_API_KEY.
//   - Sin clave configurada, se usa la API pública real.
//   - Modo real estricto: si la API falla, se devuelve error (sin sandbox-fallback).

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

type LeakCheckClient struct {
	apiKey        string
	sandbox       bool
	client        *http.Client
	mu            sync.Mutex
	lastRequest   time.Time
	minInterval   time.Duration
	publicBaseURL string
	proBaseURL    string
}

type leakCheckPublicResponse struct {
	Success bool     `json:"success"`
	Found   int      `json:"found"`
	Fields  []string `json:"fields"`
	Sources []struct {
		Name string `json:"name"`
		Date string `json:"date"`
	} `json:"sources"`
	Error string `json:"error"`
}

type leakCheckProResponse struct {
	Success bool             `json:"success"`
	Found   int              `json:"found"`
	Quota   int              `json:"quota"`
	Result  []map[string]any `json:"result"`
	Error   string           `json:"error"`
}

func NewLeakCheckClient(apiKey string, sandbox bool, timeout time.Duration) *LeakCheckClient {
	apiKey = strings.TrimSpace(apiKey)
	// La API pública permite 1 req/s; la Pro permite 3 req/s.
	interval := time.Second
	if apiKey != "" {
		interval = 350 * time.Millisecond
	}
	return &LeakCheckClient{
		apiKey:        apiKey,
		sandbox:       sandbox,
		client:        &http.Client{Timeout: timeout},
		minInterval:   interval,
		publicBaseURL: "https://leakcheck.io/api/public",
		proBaseURL:    "https://leakcheck.io/api/v2/query",
	}
}

func (c *LeakCheckClient) Name() string { return "leakcheck" }

func (c *LeakCheckClient) Analyze(ctx context.Context, target string) (ProviderResult, error) {
	target = strings.TrimSpace(target)
	if target == "" {
		return ProviderResult{}, fmt.Errorf("objetivo vacío")
	}
	if c.sandbox {
		return c.sandboxResult(target), nil
	}
	// Modo real estricto: si LeakCheck falla se devuelve el error para que el
	// escaneo quede marcado como fallido. No se generan hallazgos simulados.
	return c.live(ctx, target)
}

func (c *LeakCheckClient) live(ctx context.Context, target string) (ProviderResult, error) {
	if c.apiKey != "" {
		return c.proLookup(ctx, target)
	}
	return c.publicLookup(ctx, target)
}

func (c *LeakCheckClient) publicLookup(ctx context.Context, target string) (ProviderResult, error) {
	if err := c.waitForSlot(ctx); err != nil {
		return ProviderResult{}, err
	}
	query := normalizePublicQuery(target)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.publicEndpoint(query), nil)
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

	body, err := io.ReadAll(io.LimitReader(response.Body, 2<<20))
	if err != nil {
		return ProviderResult{}, err
	}
	if response.StatusCode == http.StatusNotFound {
		return c.cleanResult(target), nil
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return ProviderResult{}, fmt.Errorf("LeakCheck respondió HTTP %d", response.StatusCode)
	}

	var payload leakCheckPublicResponse
	if err := json.Unmarshal(body, &payload); err != nil {
		return ProviderResult{}, err
	}
	if !payload.Success {
		// La API pública responde {"success":false,"error":"Not found"} cuando
		// no hay coincidencias. Eso es un resultado limpio, no un fallo.
		if isLeakCheckNotFound(payload.Error) {
			return c.cleanResult(target), nil
		}
		msg := strings.TrimSpace(payload.Error)
		if msg == "" {
			msg = "respuesta no exitosa"
		}
		return ProviderResult{}, fmt.Errorf("LeakCheck: %s", msg)
	}
	return c.publicResult(target, payload), nil
}

// waitForSlot respeta el límite de peticiones de LeakCheck entre llamadas
// concurrentes de la misma instancia (workers, lookups rápidos, etc.).
func (c *LeakCheckClient) waitForSlot(ctx context.Context) error {
	c.mu.Lock()
	now := time.Now()
	slot := c.lastRequest.Add(c.minInterval)
	if slot.Before(now) {
		slot = now
	}
	c.lastRequest = slot
	c.mu.Unlock()

	wait := time.Until(slot)
	if wait <= 0 {
		return nil
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func (c *LeakCheckClient) publicEndpoint(query string) string {
	return c.publicBaseURL + "?check=" + url.QueryEscape(query)
}

func isLeakCheckNotFound(message string) bool {
	return strings.Contains(strings.ToLower(strings.TrimSpace(message)), "not found")
}

func (c *LeakCheckClient) proLookup(ctx context.Context, target string) (ProviderResult, error) {
	if err := c.waitForSlot(ctx); err != nil {
		return ProviderResult{}, err
	}
	query := strings.TrimSpace(target)
	endpoint := c.proBaseURL + "/" + url.PathEscape(query) + "?limit=100"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return ProviderResult{}, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("X-API-Key", c.apiKey)
	req.Header.Set("User-Agent", "CyberPulse/1.0 ThreatIntel")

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
		return ProviderResult{}, fmt.Errorf("LeakCheck Pro respondió HTTP %d", response.StatusCode)
	}

	var payload leakCheckProResponse
	if err := json.Unmarshal(body, &payload); err != nil {
		return ProviderResult{}, err
	}
	if !payload.Success {
		if isLeakCheckNotFound(payload.Error) {
			return c.cleanResult(target), nil
		}
		msg := strings.TrimSpace(payload.Error)
		if msg == "" {
			msg = "respuesta no exitosa"
		}
		return ProviderResult{}, fmt.Errorf("LeakCheck Pro: %s", msg)
	}
	return c.proResult(target, payload), nil
}

func (c *LeakCheckClient) publicResult(target string, payload leakCheckPublicResponse) ProviderResult {
	sources := make([]string, 0, len(payload.Sources))
	for _, s := range payload.Sources {
		name := strings.TrimSpace(s.Name)
		if name == "" {
			continue
		}
		if s.Date != "" {
			sources = append(sources, fmt.Sprintf("%s (%s)", name, s.Date))
		} else {
			sources = append(sources, name)
		}
	}
	fields := cleanStrings(payload.Fields)
	score := leakCheckScore(payload.Found, len(fields))
	summary := "Sin exposición conocida en las fuentes consultadas por LeakCheck."
	if payload.Found > 0 {
		summary = fmt.Sprintf("LeakCheck encontró %d coincidencias en %d fuentes conocidas.", payload.Found, len(payload.Sources))
	}

	findings := []FindingDraft{}
	if payload.Found > 0 {
		description := fmt.Sprintf("El identificador aparece en %d fuentes. Tipos de datos expuestos: %s.", len(payload.Sources), joinOrFallback(fields, "no especificados"))
		findings = append(findings, FindingDraft{
			Severity:    SeverityFromScore(score),
			Title:       "Exposición en brechas conocidas",
			Description: description,
			Score:       roundScore(score),
			Evidence: map[string]any{
				"found":   payload.Found,
				"sources": sources,
				"fields":  fields,
				"mode":    "public",
			},
		})
	}

	indicators := append([]string{}, sources...)
	if len(indicators) > 8 {
		indicators = indicators[:8]
	}

	// Confianza derivada de la evidencia: más fuentes y tipos de dato expuestos
	// implican mayor corroboración. Sin coincidencias, la respuesta limpia de la
	// API se considera fiable.
	confidence := 90.0
	if payload.Found > 0 {
		confidence = DerivedConfidence(78, float64(len(sources))*1.5, float64(len(fields))*2)
	}

	return ProviderResult{
		Provider:   "leakcheck",
		Source:     "live",
		Target:     MaskIndicator(target),
		Severity:   SeverityFromScore(score),
		Score:      roundScore(score),
		Summary:    summary,
		Confidence: confidence,
		Indicators: indicators,
		Raw: map[string]any{
			"found":   payload.Found,
			"fields":  fields,
			"sources": payload.Sources,
			"mode":    "public",
		},
		Findings: findings,
	}
}

func (c *LeakCheckClient) proResult(target string, payload leakCheckProResponse) ProviderResult {
	sources := make([]string, 0, len(payload.Result))
	fieldsSet := map[string]bool{}
	for _, row := range payload.Result {
		if src, ok := row["source"].(map[string]any); ok {
			if name, ok := src["name"].(string); ok && name != "" {
				sources = append(sources, name)
			}
		}
		if rawFields, ok := row["fields"].([]any); ok {
			for _, f := range rawFields {
				if s, ok := f.(string); ok && s != "" {
					fieldsSet[s] = true
				}
			}
		}
	}
	fields := make([]string, 0, len(fieldsSet))
	for f := range fieldsSet {
		fields = append(fields, f)
	}
	score := leakCheckScore(payload.Found, len(fields))
	summary := "Sin exposición conocida en LeakCheck Pro."
	if payload.Found > 0 {
		summary = fmt.Sprintf("LeakCheck Pro encontró %d registros asociados al objetivo.", payload.Found)
	}
	findings := []FindingDraft{}
	if payload.Found > 0 {
		findings = append(findings, FindingDraft{
			Severity:    SeverityFromScore(score),
			Title:       "Registros expuestos en brechas",
			Description: fmt.Sprintf("Se identificaron %d registros. Campos observados: %s.", payload.Found, joinOrFallback(fields, "no especificados")),
			Score:       roundScore(score),
			Evidence:    map[string]any{"found": payload.Found, "sources": sources, "fields": fields, "mode": "pro"},
		})
	}
	sources = cleanStrings(sources)
	if len(sources) > 8 {
		sources = sources[:8]
	}
	confidence := 95.0
	if payload.Found > 0 {
		confidence = DerivedConfidence(86, float64(len(fields))*2, float64(payload.Found)/10)
	}
	return ProviderResult{
		Provider: "leakcheck", Source: "live", Target: MaskIndicator(target),
		Severity: SeverityFromScore(score), Score: roundScore(score),
		Summary: summary, Confidence: confidence, Indicators: sources,
		Raw:      map[string]any{"found": payload.Found, "fields": fields, "quota": payload.Quota, "mode": "pro"},
		Findings: findings,
	}
}

func (c *LeakCheckClient) cleanResult(target string) ProviderResult {
	return ProviderResult{
		Provider: "leakcheck", Source: "live", Target: MaskIndicator(target),
		Severity: "info", Score: 4,
		Summary:    "Sin exposición conocida en las fuentes de LeakCheck.",
		Confidence: 90, Indicators: []string{},
		Raw:      map[string]any{"found": 0, "fields": []string{}, "sources": []any{}, "mode": "public"},
		Findings: []FindingDraft{},
	}
}

func (c *LeakCheckClient) sandboxResult(target string) ProviderResult {
	score := DeterministicScore(target+"leakcheck-sandbox", 20, 94)
	breaches := []string{"Colección de credenciales 2024", "Foro comprometido 2023", "Servicio SaaS expuesto 2025", "Marketplace filtrado 2022"}
	selected := DeterministicPick(target+"leakcheck-breach", breaches)
	fields := []string{"email", "password", "username"}
	count := int(score*120) + 1
	return ProviderResult{
		Provider: "leakcheck", Source: "sandbox", Target: MaskIndicator(target),
		Severity: SeverityFromScore(score), Score: roundScore(score),
		Summary:    fmt.Sprintf("Sandbox determinístico: %d coincidencias asociadas a \"%s\".", count, selected),
		Confidence: 80, Indicators: []string{selected},
		Raw: map[string]any{"found": count, "sources": []map[string]string{{"name": selected, "date": "2024-06"}}, "fields": fields, "mode": "sandbox"},
		Findings: []FindingDraft{{
			Severity:    SeverityFromScore(score),
			Title:       "Posible exposición en brecha (sandbox)",
			Description: fmt.Sprintf("El modo sandbox correlacionó el objetivo con la fuente %s. Tipos de datos: %s.", selected, strings.Join(fields, ", ")),
			Score:       roundScore(score),
			Evidence:    map[string]any{"found": count, "source": selected, "fields": fields, "mode": "sandbox"},
		}},
	}
}

func normalizePublicQuery(target string) string {
	// La API pública acepta email, hash SHA256 truncado a 24 chars, o username.
	// Para emails, usar tal cual. Para otros, enviar tal cual; la API detecta el tipo.
	if strings.Contains(target, "@") {
		return target
	}
	// Si parece un hash largo, no lo tocamos. Si es una contraseña/valor sensible,
	// la API pública no soporta búsqueda por contraseña; enviamos el hash para evitar exponerla.
	if strings.ContainsAny(target, " /:") || len(target) > 64 {
		sum := sha256.Sum256([]byte(target))
		return hex.EncodeToString(sum[:])[:24]
	}
	return target
}

func leakCheckScore(found, fieldCount int) float64 {
	if found <= 0 {
		return 4
	}
	score := 35.0 + float64(found)*4.0 + float64(fieldCount)*3.0
	if score > 98 {
		score = 98
	}
	return score
}

func cleanStrings(values []string) []string {
	out := make([]string, 0, len(values))
	seen := map[string]bool{}
	for _, v := range values {
		v = strings.TrimSpace(v)
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	return out
}

func joinOrFallback(values []string, fallback string) string {
	if len(values) == 0 {
		return fallback
	}
	return strings.Join(values, ", ")
}
