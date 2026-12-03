package handlers

import (
	"net/http"
	"sort"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"cyberpulse/backend/internal/models"
	redisstore "cyberpulse/backend/internal/redis"
)

func normalizeProviders(providers []string) []string {
	selected := map[string]bool{}
	for _, provider := range providers {
		switch provider {
		case "all":
			selected["leakcheck"] = true
			selected["shodan"] = true
			selected["virustotal"] = true
		case "hibp": // alias legado
			selected["leakcheck"] = true
		case "leakcheck", "shodan", "virustotal":
			selected[provider] = true
		}
	}
	result := make([]string, 0, len(selected))
	for provider := range selected {
		result = append(result, provider)
	}
	sort.Strings(result)
	return result
}

// TriggerScan godoc
// @Summary Encola un análisis asíncrono de inteligencia de amenazas
// @Tags scans
// @Security BearerAuth
// @Accept json
// @Produce json
// @Param request body models.ScanRequest true "Objetivo y proveedores"
// @Success 202 {object} map[string]any
// @Router /scans [post]
func (a *API) TriggerScan(c *gin.Context) {
	var request models.ScanRequest
	if !bindValid(c, a.validate, &request) {
		return
	}
	user, ok := currentUser(c)
	if !ok {
		fail(c, http.StatusUnauthorized, "autenticación requerida", nil)
		return
	}
	providers := normalizeProviders(request.Providers)
	scanIDs := make([]string, 0, len(providers))
	for _, provider := range providers {
		source := "live"
		if a.cfg.SandboxFor(provider) {
			source = "sandbox"
		}
		id := uuid.New()
		if err := a.db.CreateScanWithID(c.Request.Context(), id, mustUUID(user.ID), provider, request.Target, source); err != nil {
			handleError(c, err)
			return
		}
		job := redisstore.AnalysisJob{
			ID: id.String(), OwnerID: user.ID, Provider: provider, Target: request.Target,
			RequestedBy: user.ID, QueuedAt: time.Now().UTC(),
		}
		if err := a.store.EnqueueAnalysis(c.Request.Context(), job); err != nil {
			handleError(c, err)
			return
		}
		scanIDs = append(scanIDs, id.String())
	}
	ip, userAgent := clientInfo(c)
	_ = a.db.CreateAuditLog(c.Request.Context(), mustUUID(user.ID), "scan.queued", "scan", "", ip, userAgent,
		map[string]any{"target": request.Target, "providers": providers})
	respond(c, http.StatusAccepted, gin.H{
		"scan_ids": scanIDs, "queued": len(scanIDs), "sandbox": a.cfg.SandboxMode,
	})
}

// ListScans godoc
// @Summary Lista escaneos
// @Tags scans
// @Security BearerAuth
// @Produce json
// @Success 200 {array} models.Scan
// @Router /scans [get]
func (a *API) ListScans(c *gin.Context) {
	user, ok := currentUser(c)
	if !ok {
		fail(c, http.StatusUnauthorized, "autenticación requerida", nil)
		return
	}
	limit, offset := pagination(c)
	scans, err := a.db.ListScans(c.Request.Context(), mustUUID(user.ID), isAdmin(c), limit, offset)
	if err != nil {
		handleError(c, err)
		return
	}
	respond(c, http.StatusOK, scans)
}

// GetScan godoc
// @Summary Obtiene un escaneo con sus hallazgos
// @Tags scans
// @Security BearerAuth
// @Produce json
// @Param id path string true "UUID del escaneo"
// @Success 200 {object} map[string]any
// @Router /scans/{id} [get]
func (a *API) GetScan(c *gin.Context) {
	user, ok := currentUser(c)
	if !ok {
		fail(c, http.StatusUnauthorized, "autenticación requerida", nil)
		return
	}
	scan, err := a.db.GetScan(c.Request.Context(), mustUUID(user.ID), isAdmin(c), c.Param("id"))
	if err != nil {
		handleError(c, err)
		return
	}
	findings, err := a.db.ListFindingsByScan(c.Request.Context(), mustUUID(user.ID), isAdmin(c), c.Param("id"))
	if err != nil {
		handleError(c, err)
		return
	}
	respond(c, http.StatusOK, gin.H{"scan": scan, "findings": findings})
}

// QuickLookup godoc
// @Summary Ejecuta una consulta sincrónica contra los proveedores seleccionados
// @Tags scans
// @Security BearerAuth
// @Accept json
// @Produce json
// @Param request body models.ThreatLookupRequest true "Consulta"
// @Success 200 {array} map[string]any
// @Router /scans/lookup [post]
func (a *API) QuickLookup(c *gin.Context) {
	var request models.ThreatLookupRequest
	if !bindValid(c, a.validate, &request) {
		return
	}
	user, ok := currentUser(c)
	if !ok {
		fail(c, http.StatusUnauthorized, "autenticación requerida", nil)
		return
	}
	results, err := a.orch.Analyze(c.Request.Context(), []string{request.Provider}, request.Target)
	if err != nil {
		fail(c, http.StatusBadGateway, "los proveedores no respondieron", err.Error())
		return
	}
	ip, userAgent := clientInfo(c)
	_ = a.db.CreateAuditLog(c.Request.Context(), mustUUID(user.ID), "scan.quick_lookup", "threat", "", ip, userAgent,
		map[string]any{"provider": request.Provider})
	respond(c, http.StatusOK, results)
}
