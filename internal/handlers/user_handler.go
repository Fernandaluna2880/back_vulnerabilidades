package handlers

import (
	"net/http"

	"github.com/gin-gonic/gin"

	"cyberpulse/backend/internal/models"
)

// ListUsers godoc
// @Summary Lista usuarios del sistema (solo admin)
// @Tags users
// @Security BearerAuth
// @Produce json
// @Success 200 {array} models.User
// @Router /users [get]
func (a *API) ListUsers(c *gin.Context) {
	users, err := a.db.ListUsers(c.Request.Context())
	if err != nil {
		handleError(c, err)
		return
	}
	respond(c, http.StatusOK, users)
}

// CreateUser godoc
// @Summary Crea un usuario con rol RBAC (solo admin)
// @Tags users
// @Security BearerAuth
// @Accept json
// @Produce json
// @Param request body models.RegisterRequest true "Usuario"
// @Success 201 {object} models.User
// @Router /users [post]
func (a *API) CreateUser(c *gin.Context) {
	a.Register(c)
}

// UpdateUserRole godoc
// @Summary Cambia el rol de un usuario (solo admin)
// @Tags users
// @Security BearerAuth
// @Accept json
// @Produce json
// @Param id path string true "UUID del usuario"
// @Param request body models.UserRoleUpdateRequest true "Rol"
// @Success 200 {object} map[string]string
// @Router /users/{id}/role [patch]
func (a *API) UpdateUserRole(c *gin.Context) {
	var request models.UserRoleUpdateRequest
	if !bindValid(c, a.validate, &request) {
		return
	}
	if err := a.db.UpdateUserRole(c.Request.Context(), c.Param("id"), request.Role); err != nil {
		handleError(c, err)
		return
	}
	ip, userAgent := clientInfo(c)
	_ = a.db.CreateAuditLog(c.Request.Context(), mustUUID(actorID(c)), "user.role_changed", "user", c.Param("id"), ip, userAgent,
		map[string]any{"role": request.Role})
	respond(c, http.StatusOK, gin.H{"message": "rol actualizado"})
}

// UpdateUserActive godoc
// @Summary Activa o desactiva un usuario (solo admin)
// @Tags users
// @Security BearerAuth
// @Accept json
// @Produce json
// @Param id path string true "UUID del usuario"
// @Param request body models.UserActiveUpdateRequest true "Estado"
// @Success 200 {object} map[string]string
// @Router /users/{id}/active [patch]
func (a *API) UpdateUserActive(c *gin.Context) {
	var request models.UserActiveUpdateRequest
	if !bindValid(c, a.validate, &request) {
		return
	}
	if err := a.db.UpdateUserActive(c.Request.Context(), c.Param("id"), request.IsActive); err != nil {
		handleError(c, err)
		return
	}
	ip, userAgent := clientInfo(c)
	_ = a.db.CreateAuditLog(c.Request.Context(), mustUUID(actorID(c)), "user.active_changed", "user", c.Param("id"), ip, userAgent,
		map[string]any{"is_active": request.IsActive})
	respond(c, http.StatusOK, gin.H{"message": "estado actualizado"})
}

// ListAuditLogs godoc
// @Summary Lista bitácora de auditoría (solo admin)
// @Tags users
// @Security BearerAuth
// @Produce json
// @Success 200 {array} models.AuditLog
// @Router /users/audit [get]
func (a *API) ListAuditLogs(c *gin.Context) {
	limit, offset := pagination(c)
	logs, err := a.db.ListAuditLogs(c.Request.Context(), limit, offset)
	if err != nil {
		handleError(c, err)
		return
	}
	respond(c, http.StatusOK, logs)
}
