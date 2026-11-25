package handlers

import (
	"net/http"

	"github.com/gin-gonic/gin"

	_ "cyberpulse/backend/internal/models"
)

// ListThreatEvents godoc
// @Summary Lista eventos de inteligencia de amenazas
// @Tags threats
// @Security BearerAuth
// @Produce json
// @Param unread_only query bool false "Solo no leídos"
// @Success 200 {array} models.ThreatEvent
// @Router /threats [get]
func (a *API) ListThreatEvents(c *gin.Context) {
	user, ok := currentUser(c)
	if !ok {
		fail(c, http.StatusUnauthorized, "autenticación requerida", nil)
		return
	}
	limit, _ := pagination(c)
	unreadOnly := c.Query("unread_only") == "true"
	events, err := a.db.ListThreatEvents(c.Request.Context(), mustUUID(user.ID), isAdmin(c), unreadOnly, limit)
	if err != nil {
		handleError(c, err)
		return
	}
	respond(c, http.StatusOK, events)
}

// MarkThreatRead godoc
// @Summary Marca un evento de amenaza como leído
// @Tags threats
// @Security BearerAuth
// @Produce json
// @Param id path string true "UUID del evento"
// @Success 200 {object} map[string]string
// @Router /threats/{id}/read [patch]
func (a *API) MarkThreatRead(c *gin.Context) {
	user, ok := currentUser(c)
	if !ok {
		fail(c, http.StatusUnauthorized, "autenticación requerida", nil)
		return
	}
	if err := a.db.MarkThreatRead(c.Request.Context(), mustUUID(user.ID), isAdmin(c), c.Param("id")); err != nil {
		handleError(c, err)
		return
	}
	respond(c, http.StatusOK, gin.H{"message": "evento marcado como leído"})
}
