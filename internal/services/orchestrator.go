package services

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"sync"

	"cyberpulse/backend/internal/config"
	threathub "cyberpulse/backend/internal/services/threat_intel"
)

type Analyzer interface {
	Name() string
	Analyze(ctx context.Context, target string) (threathub.ProviderResult, error)
}

type Orchestrator struct {
	analyzers map[string]Analyzer
	semaphore chan struct{}
}

func NewOrchestrator(cfg *config.Config) *Orchestrator {
	// Sin clave se usa la API pública de LeakCheck, así que no entra en sandbox
	// individual por ausencia de key (a diferencia de Shodan/VirusTotal).
	leakcheck := threathub.NewLeakCheckClient(cfg.LeakCheckAPIKey, cfg.SandboxFor("leakcheck"), cfg.ThreatIntelTimeout)
	shodan := threathub.NewShodanClient(cfg.ShodanAPIKey, cfg.UseSandbox(cfg.ShodanAPIKey), cfg.ThreatIntelTimeout)
	virustotal := threathub.NewVirusTotalClient(cfg.VirusTotalAPIKey, cfg.UseSandbox(cfg.VirusTotalAPIKey), cfg.ThreatIntelTimeout)
	return &Orchestrator{
		// "hibp" se conserva como alias de entrada para clients antiguos.
		analyzers: map[string]Analyzer{
			"leakcheck":  leakcheck,
			"hibp":       leakcheck,
			"shodan":     shodan,
			"virustotal": virustotal,
		},
		semaphore: make(chan struct{}, cfg.ThreatIntelWorkers),
	}
}

func (o *Orchestrator) Analyze(ctx context.Context, providers []string, target string) ([]threathub.ProviderResult, error) {
	for _, provider := range providers {
		if provider != "all" && !knownProvider(provider) {
			return nil, fmt.Errorf("proveedor desconocido: %s", provider)
		}
	}
	selected := normalizeProviders(providers)
	if len(selected) == 0 {
		selected = []string{"leakcheck", "shodan", "virustotal"}
	}

	type outcome struct {
		result threathub.ProviderResult
		err    error
	}
	results := make(chan outcome, len(selected))
	var wait sync.WaitGroup
	for _, provider := range selected {
		analyzer, exists := o.analyzers[provider]
		if !exists {
			return nil, fmt.Errorf("proveedor no configurado: %s", provider)
		}
		wait.Add(1)
		go func(name string, engine Analyzer) {
			defer wait.Done()
			select {
			case o.semaphore <- struct{}{}:
				defer func() { <-o.semaphore }()
			case <-ctx.Done():
				results <- outcome{err: ctx.Err()}
				return
			}
			result, err := engine.Analyze(ctx, target)
			results <- outcome{result: result, err: err}
		}(provider, analyzer)
	}
	wait.Wait()
	close(results)

	output := make([]threathub.ProviderResult, 0, len(selected))
	failures := make([]error, 0, len(selected))
	for item := range results {
		if item.err != nil {
			failures = append(failures, item.err)
			continue
		}
		output = append(output, item.result)
	}
	if len(output) == 0 {
		if len(failures) > 0 {
			return nil, fmt.Errorf("todos los proveedores fallaron: %w", errors.Join(failures...))
		}
		return nil, fmt.Errorf("no se generaron resultados de inteligencia")
	}
	sort.Slice(output, func(i, j int) bool { return output[i].Provider < output[j].Provider })
	return output, nil
}

func knownProvider(provider string) bool {
	switch provider {
	case "leakcheck", "hibp", "shodan", "virustotal":
		return true
	default:
		return false
	}
}

func normalizeProviders(providers []string) []string {
	unique := make(map[string]bool)
	for _, provider := range providers {
		switch provider {
		case "all":
			unique["leakcheck"] = true
			unique["shodan"] = true
			unique["virustotal"] = true
		case "hibp": // alias legado
			unique["leakcheck"] = true
		case "leakcheck", "shodan", "virustotal":
			unique[provider] = true
		}
	}
	result := make([]string, 0, len(unique))
	for provider := range unique {
		result = append(result, provider)
	}
	sort.Strings(result)
	return result
}

func severityFromScore(score float64) string {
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
