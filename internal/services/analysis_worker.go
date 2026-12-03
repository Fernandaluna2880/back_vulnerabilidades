package services

import (
	"context"
	"log"
	"time"

	"github.com/google/uuid"

	"cyberpulse/backend/internal/config"
	"cyberpulse/backend/internal/database"
	redisstore "cyberpulse/backend/internal/redis"
)

type AnalysisWorkerPool struct {
	cfg    *config.Config
	db     *database.DB
	store  *redisstore.Client
	orch   *Orchestrator
	hub    *RealtimeHub
	cancel context.CancelFunc
	done   chan struct{}
}

func NewAnalysisWorkerPool(cfg *config.Config, db *database.DB, store *redisstore.Client, orch *Orchestrator, hub *RealtimeHub) *AnalysisWorkerPool {
	return &AnalysisWorkerPool{cfg: cfg, db: db, store: store, orch: orch, hub: hub, done: make(chan struct{})}
}

func (w *AnalysisWorkerPool) Start(ctx context.Context) {
	workerCtx, cancel := context.WithCancel(ctx)
	w.cancel = cancel
	for index := 0; index < w.cfg.ThreatIntelWorkers; index++ {
		go w.loop(workerCtx, index+1)
	}
	go func() {
		<-workerCtx.Done()
		close(w.done)
	}()
}

func (w *AnalysisWorkerPool) Stop() {
	if w.cancel != nil {
		w.cancel()
	}
}

func (w *AnalysisWorkerPool) loop(ctx context.Context, workerID int) {
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		job, err := w.store.DequeueAnalysis(ctx, 3*time.Second)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			log.Printf("worker %d: error al consultar cola: %v", workerID, err)
			time.Sleep(time.Second)
			continue
		}
		if job == nil {
			continue
		}
		w.process(ctx, job)
	}
}

func (w *AnalysisWorkerPool) process(ctx context.Context, job *redisstore.AnalysisJob) {
	ownerID, err := uuid.Parse(job.OwnerID)
	if err != nil {
		return
	}
	scanID, err := uuid.Parse(job.ID)
	if err != nil {
		scanID = uuid.New()
	}
	source := "live"
	if w.cfg.SandboxFor(job.Provider) {
		source = "sandbox"
	}
	if err := w.db.CreateScanWithID(ctx, scanID, ownerID, job.Provider, job.Target, source); err != nil {
		log.Printf("worker: no se pudo crear escaneo: %v", err)
		return
	}
	_ = w.db.UpdateScan(ctx, scanID, "running", source, 0, map[string]any{"status": "running"}, false)

	sourceMode := source
	results, err := w.orch.Analyze(ctx, []string{job.Provider}, job.Target)
	if err != nil || len(results) == 0 {
		message := "El análisis externo no devolvió resultados; revisa la configuración de proveedores."
		if err != nil {
			message = err.Error()
		}
		_ = w.db.UpdateScan(ctx, scanID, "failed", sourceMode, 0, map[string]any{"error": message}, true)
		w.hub.PublishToUser(ownerID, RealtimeEvent{
			Type: "scan_failed", Title: "Análisis fallido", Message: message,
			Severity: "high", UserID: ownerID,
		})
		return
	}

	riskScore := 0.0
	for _, result := range results {
		if result.Score > riskScore {
			riskScore = result.Score
		}
		if result.Source != "" && result.Source != "live" {
			sourceMode = result.Source
		}
		for _, finding := range result.Findings {
			if err := w.db.CreateFinding(ctx, scanID, ownerID, result.Provider, finding.Severity,
				finding.Title, finding.Description, finding.CVE, finding.Score, finding.Evidence); err != nil {
				log.Printf("worker: error guardando hallazgo: %v", err)
			}
		}
		if result.Severity == "high" || result.Severity == "critical" {
			_ = w.db.CreateThreatEvent(ctx, ownerID, result.Provider, result.Target, result.Severity,
				result.Summary, result.Summary, result.Confidence, result.Source, result.Raw)
		}
	}

	raw := map[string]any{
		"providers": results,
		"source":    sourceMode,
		"target":    job.Target,
	}
	if err := w.db.UpdateScan(ctx, scanID, "completed", sourceMode, riskScore, raw, true); err != nil {
		log.Printf("worker: error actualizando escaneo: %v", err)
	}
	_ = w.db.CreateAuditLog(ctx, mustUUID(job.RequestedBy), "scan.completed", "scan", scanID.String(),
		"", "", map[string]any{"provider": job.Provider, "risk_score": riskScore, "source": sourceMode})

	severity := "info"
	if riskScore >= 40 {
		severity = severityFromScore(riskScore)
	}
	w.hub.Publish(RealtimeEvent{
		Type: "scan_completed", Title: "Análisis completado",
		Message:  "CyberPulse finalizó un análisis de inteligencia de amenazas.",
		Severity: severity, UserID: ownerID,
		Data: map[string]any{"scan_id": scanID.String(), "target": job.Target, "risk_score": riskScore},
	})
}
