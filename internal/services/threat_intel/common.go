package threat_intel

import (
	"fmt"
	"hash/fnv"
	"math"
	"strings"
)

type FindingDraft struct {
	Severity    string         `json:"severity"`
	Title       string         `json:"title"`
	Description string         `json:"description"`
	CVE         string         `json:"cve,omitempty"`
	Score       float64        `json:"score"`
	Evidence    map[string]any `json:"evidence,omitempty"`
}

type ProviderResult struct {
	Provider   string         `json:"provider"`
	Source     string         `json:"source"`
	Target     string         `json:"target"`
	Severity   string         `json:"severity"`
	Score      float64        `json:"score"`
	Summary    string         `json:"summary"`
	Confidence float64        `json:"confidence"`
	Indicators []string       `json:"indicators"`
	Raw        map[string]any `json:"raw"`
	Findings   []FindingDraft `json:"findings"`
}

func DeterministicScore(seed string, min, max float64) float64 {
	hasher := fnv.New64a()
	_, _ = hasher.Write([]byte(seed))
	value := float64(hasher.Sum64()%10000) / 10000
	return math.Round((min+value*(max-min))*100) / 100
}

func DeterministicPick(seed string, candidates []string) string {
	if len(candidates) == 0 {
		return ""
	}
	hasher := fnv.New64a()
	_, _ = hasher.Write([]byte(seed))
	return candidates[hasher.Sum64()%uint64(len(candidates))]
}

func DeterministicIndices(seed string, count, size int) []uint {
	if size <= 0 {
		return nil
	}
	hasher := fnv.New64a()
	_, _ = hasher.Write([]byte(seed))
	value := uint(hasher.Sum64())
	limit := uint(size)
	result := make([]uint, 0, count)
	for i := 0; i < count && i < size; i++ {
		result = append(result, (value+uint(i)*37)%limit)
	}
	return result
}

func MaskIndicator(value string) string {
	if len(value) <= 4 {
		return "****"
	}
	return value[:2] + strings.Repeat("*", len(value)-4) + value[len(value)-2:]
}

func SeverityFromScore(score float64) string {
	switch {
	case score >= 85:
		return "critical"
	case score >= 65:
		return "high"
	case score >= 40:
		return "medium"
	case score >= 20:
		return "low"
	default:
		return "info"
	}
}

// DerivedConfidence calcula una confianza 0-100 a partir de la evidencia real
// devuelta por el proveedor (fuentes, campos, puertos, detecciones, etc.).
// No es una probabilidad reportada por la fuente: es una medida de cuánta
// evidencia corroborante respalda el hallazgo.
func DerivedConfidence(base float64, factors ...float64) float64 {
	value := base
	for _, factor := range factors {
		value += factor
	}
	if value > 99 {
		value = 99
	}
	if value < 1 {
		value = 1
	}
	return math.Round(value)
}

func FallbackSummary(provider, reason string) string {
	return fmt.Sprintf("%s ejecutado en modo sandbox de contingencia: %s", strings.ToUpper(provider), reason)
}

func roundScore(value float64) float64 {
	return math.Round(value*100) / 100
}
