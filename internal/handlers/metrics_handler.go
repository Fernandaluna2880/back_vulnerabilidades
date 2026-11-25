package handlers

import (
	"net/http"

	"github.com/gin-gonic/gin"
)

// DashboardMetrics godoc
// @Summary Devuelve KPIs y series temporales del panel SOC
// @Tags metrics
// @Security BearerAuth
// @Produce json
// @Success 200 {object} map[string]any
// @Router /metrics/dashboard [get]
func (a *API) DashboardMetrics(c *gin.Context) {
	user, ok := currentUser(c)
	if !ok {
		fail(c, http.StatusUnauthorized, "autenticación requerida", nil)
		return
	}
	metrics, err := a.db.DashboardMetrics(c.Request.Context(), mustUUID(user.ID), isAdmin(c))
	if err != nil {
		handleError(c, err)
		return
	}
	respond(c, http.StatusOK, metrics)
}
