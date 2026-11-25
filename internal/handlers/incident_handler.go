package handlers

import (
	"net/http"

	"github.com/gin-gonic/gin"

	"cyberpulse/backend/internal/models"
)

// ListIncidents godoc
// @Summary Lista incidentes
// @Tags incidents
// @Security BearerAuth
// @Produce json
// @Success 200 {array} models.Incident
// @Router /incidents [get]
func (a *API) ListIncidents(c *gin.Context) {
	user, ok := currentUser(c)
	if !ok {
		fail(c, http.StatusUnauthorized, "autenticación requerida", nil)
		return
	}
	limit, offset := pagination(c)
	incidents, err := a.db.ListIncidents(c.Request.Context(), mustUUID(user.ID), isAdmin(c), limit, offset)
	if err != nil {
		handleError(c, err)
		return
	}
	respond(c, http.StatusOK, incidents)
}

// GetIncident godoc
// @Summary Obtiene un incidente y su bitácora
// @Tags incidents
// @Security BearerAuth
// @Produce json
// @Param id path string true "UUID del incidente"
// @Success 200 {object} map[string]any
// @Router /incidents/{id} [get]
func (a *API) GetIncident(c *gin.Context) {
	user, ok := currentUser(c)
	if !ok {
		fail(c, http.StatusUnauthorized, "autenticación requerida", nil)
		return
	}
	incident, err := a.db.GetIncident(c.Request.Context(), mustUUID(user.ID), isAdmin(c), c.Param("id"))
	if err != nil {
		handleError(c, err)
		return
	}
	events, err := a.db.ListIncidentEvents(c.Request.Context(), mustUUID(user.ID), isAdmin(c), c.Param("id"))
	if err != nil {
		handleError(c, err)
		return
	}
	respond(c, http.StatusOK, gin.H{"incident": incident, "events": events})
}

// CreateIncident godoc
// @Summary Crea un incidente
// @Tags incidents
// @Security BearerAuth
// @Accept json
// @Produce json
// @Param request body models.IncidentCreateRequest true "Incidente"
// @Success 201 {object} models.Incident
// @Router /incidents [post]
func (a *API) CreateIncident(c *gin.Context) {
	var request models.IncidentCreateRequest
	if !bindValid(c, a.validate, &request) {
		return
	}
	user, ok := currentUser(c)
	if !ok {
		fail(c, http.StatusUnauthorized, "autenticación requerida", nil)
		return
	}
	ip, userAgent := clientInfo(c)
	incident, err := a.incidents.Create(c.Request.Context(), mustUUID(user.ID), mustUUID(user.ID), request, ip, userAgent)
	if err != nil {
		handleError(c, err)
		return
	}
	respond(c, http.StatusCreated, incident)
}

// UpdateIncident godoc
// @Summary Actualiza el ciclo de vida de un incidente
// @Tags incidents
// @Security BearerAuth
// @Accept json
// @Produce json
// @Param id path string true "UUID del incidente"
// @Param request body models.IncidentUpdateRequest true "Cambios"
// @Success 200 {object} models.Incident
// @Router /incidents/{id} [patch]
func (a *API) UpdateIncident(c *gin.Context) {
	var request models.IncidentUpdateRequest
	if !bindValid(c, a.validate, &request) {
		return
	}
	user, ok := currentUser(c)
	if !ok {
		fail(c, http.StatusUnauthorized, "autenticación requerida", nil)
		return
	}
	ip, userAgent := clientInfo(c)
	incident, err := a.incidents.Update(c.Request.Context(), mustUUID(user.ID), isAdmin(c), mustUUID(user.ID), c.Param("id"), request, ip, userAgent)
	if err != nil {
		handleError(c, err)
		return
	}
	respond(c, http.StatusOK, incident)
}

// AddIncidentEvent godoc
// @Summary Agrega una entrada a la bitácora del incidente
// @Tags incidents
// @Security BearerAuth
// @Accept json
// @Produce json
// @Param id path string true "UUID del incidente"
// @Param request body models.IncidentEventRequest true "Entrada"
// @Success 201 {object} models.IncidentEvent
// @Router /incidents/{id}/events [post]
func (a *API) AddIncidentEvent(c *gin.Context) {
	var request models.IncidentEventRequest
	if !bindValid(c, a.validate, &request) {
		return
	}
	user, ok := currentUser(c)
	if !ok {
		fail(c, http.StatusUnauthorized, "autenticación requerida", nil)
		return
	}
	event, err := a.incidents.AddEvent(c.Request.Context(), mustUUID(user.ID), mustUUID(user.ID), c.Param("id"), request)
	if err != nil {
		handleError(c, err)
		return
	}
	respond(c, http.StatusCreated, event)
}

// ResolveIncident godoc
// @Summary Resuelve un incidente
// @Tags incidents
// @Security BearerAuth
// @Accept json
// @Produce json
// @Param id path string true "UUID del incidente"
// @Param request body map[string]string false "Nota de resolución"
// @Success 200 {object} models.Incident
// @Router /incidents/{id}/resolve [post]
func (a *API) ResolveIncident(c *gin.Context) {
	var request struct {
		Note string `json:"note"`
	}
	_ = c.ShouldBindJSON(&request)
	user, ok := currentUser(c)
	if !ok {
		fail(c, http.StatusUnauthorized, "autenticación requerida", nil)
		return
	}
	ip, userAgent := clientInfo(c)
	incident, err := a.incidents.Resolve(c.Request.Context(), mustUUID(user.ID), isAdmin(c), mustUUID(user.ID), c.Param("id"), request.Note, ip, userAgent)
	if err != nil {
		handleError(c, err)
		return
	}
	respond(c, http.StatusOK, incident)
}

// DeleteIncident godoc
// @Summary Elimina un incidente propio
// @Tags incidents
// @Security BearerAuth
// @Produce json
// @Param id path string true "UUID del incidente"
// @Success 200 {object} map[string]string
// @Router /incidents/{id} [delete]
func (a *API) DeleteIncident(c *gin.Context) {
	user, ok := currentUser(c)
	if !ok {
		fail(c, http.StatusUnauthorized, "autenticación requerida", nil)
		return
	}
	ip, userAgent := clientInfo(c)
	if err := a.incidents.Delete(c.Request.Context(), mustUUID(user.ID), isAdmin(c), mustUUID(user.ID), c.Param("id"), ip, userAgent); err != nil {
		handleError(c, err)
		return
	}
	respond(c, http.StatusOK, gin.H{"message": "incidente eliminado"})
}
