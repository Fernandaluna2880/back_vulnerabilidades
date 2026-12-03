package services

import (
	"context"
	"errors"
	"testing"

	threathub "cyberpulse/backend/internal/services/threat_intel"
)

type stubAnalyzer struct {
	name   string
	result threathub.ProviderResult
	err    error
}

func (s stubAnalyzer) Name() string { return s.name }

func (s stubAnalyzer) Analyze(context.Context, string) (threathub.ProviderResult, error) {
	return s.result, s.err
}

func newTestOrchestrator(analyzers map[string]Analyzer) *Orchestrator {
	return &Orchestrator{analyzers: analyzers, semaphore: make(chan struct{}, 2)}
}

func TestOrchestratorRunsSelectedProvidersConcurrently(t *testing.T) {
	orchestrator := newTestOrchestrator(map[string]Analyzer{
		"leakcheck":  stubAnalyzer{name: "leakcheck", result: threathub.ProviderResult{Provider: "leakcheck", Score: 10}},
		"shodan":     stubAnalyzer{name: "shodan", result: threathub.ProviderResult{Provider: "shodan", Score: 20}},
		"virustotal": stubAnalyzer{name: "virustotal", result: threathub.ProviderResult{Provider: "virustotal", Score: 30}},
	})

	results, err := orchestrator.Analyze(context.Background(), []string{"virustotal", "leakcheck"}, "example.com")
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 2 || results[0].Provider != "leakcheck" || results[1].Provider != "virustotal" {
		t.Fatalf("resultados inesperados: %+v", results)
	}
}

func TestOrchestratorKeepsHIBPAliasWorking(t *testing.T) {
	orchestrator := newTestOrchestrator(map[string]Analyzer{
		"leakcheck": stubAnalyzer{name: "leakcheck", result: threathub.ProviderResult{Provider: "leakcheck", Score: 10}},
	})

	results, err := orchestrator.Analyze(context.Background(), []string{"hibp"}, "user@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 1 || results[0].Provider != "leakcheck" {
		t.Fatalf("el alias hibp debería resolverse a leakcheck: %+v", results)
	}
}

func TestOrchestratorRejectsUnknownProvider(t *testing.T) {
	orchestrator := newTestOrchestrator(map[string]Analyzer{})
	if _, err := orchestrator.Analyze(context.Background(), []string{"nmap"}, "example.com"); err == nil {
		t.Fatal("se aceptó un proveedor desconocido")
	}
}

func TestOrchestratorReportsTotalFailure(t *testing.T) {
	orchestrator := newTestOrchestrator(map[string]Analyzer{
		"leakcheck": stubAnalyzer{name: "leakcheck", err: errors.New("upstream caído")},
	})
	if _, err := orchestrator.Analyze(context.Background(), []string{"leakcheck"}, "example.com"); err == nil {
		t.Fatal("se ocultó el fallo de todos los proveedores")
	}
}

func TestNormalizeProviders(t *testing.T) {
	got := normalizeProviders([]string{"all", "hibp", "hibp", "invalid"})
	if len(got) != 3 || got[0] != "leakcheck" || got[1] != "shodan" || got[2] != "virustotal" {
		t.Fatalf("normalización inesperada: %v", got)
	}
}
