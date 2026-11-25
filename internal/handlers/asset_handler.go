package handlers

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"cyberpulse/backend/internal/models"
)

// ListAssets godoc
// @Summary Lista activos monitoreados
// @Tags assets
// @Security BearerAuth
// @Produce json
// @Param limit query int false "Límite"
// @Param offset query int false "Desplazamiento"
// @Success 200 {array} models.Asset
// @Router /assets [get]
func (a *API) ListAssets(c *gin.Context) {
	user, ok := currentUser(c)
	if !ok {
		fail(c, http.StatusUnauthorized, "autenticación requerida", nil)
		return
	}
	limit, offset := pagination(c)
	assets, err := a.db.ListAssets(c.Request.Context(), mustUUID(user.ID), isAdmin(c), limit, offset)
	if err != nil {
		handleError(c, err)
		return
	}
	respond(c, http.StatusOK, assets)
}

// GetAsset godoc
// @Summary Obtiene un activo por identificador
// @Tags assets
// @Security BearerAuth
// @Produce json
// @Param id path string true "UUID del activo"
// @Param reveal query bool false "Revelar credencial cifrada"
// @Success 200 {object} models.Asset
// @Router /assets/{id} [get]
func (a *API) GetAsset(c *gin.Context) {
	user, ok := currentUser(c)
	if !ok {
		fail(c, http.StatusUnauthorized, "autenticación requerida", nil)
		return
	}
	asset, err := a.db.GetAsset(c.Request.Context(), mustUUID(user.ID), isAdmin(c), c.Param("id"))
	if err != nil {
		handleError(c, err)
		return
	}
	if asset.Type == "credential" && c.Query("reveal") == "true" && (isAdmin(c) || asset.OwnerID == user.ID) {
		if decrypted, err := a.aes.Decrypt(asset.EncryptedValue); err == nil {
			asset.Value = decrypted
		}
	}
	respond(c, http.StatusOK, asset)
}

// CreateAsset godoc
// @Summary Registra un activo monitoreado
// @Tags assets
// @Security BearerAuth
// @Accept json
// @Produce json
// @Param request body models.AssetCreateRequest true "Activo"
// @Success 201 {object} models.Asset
// @Router /assets [post]
func (a *API) CreateAsset(c *gin.Context) {
	var request models.AssetCreateRequest
	if !bindValid(c, a.validate, &request) {
		return
	}
	user, ok := currentUser(c)
	if !ok {
		fail(c, http.StatusUnauthorized, "autenticación requerida", nil)
		return
	}
	asset, err := a.db.CreateAsset(c.Request.Context(), mustUUID(user.ID), request)
	if err != nil {
		handleError(c, err)
		return
	}
	ip, userAgent := clientInfo(c)
	_ = a.db.CreateAuditLog(c.Request.Context(), mustUUID(user.ID), "asset.created", "asset", asset.ID, ip, userAgent,
		map[string]any{"type": asset.Type})
	respond(c, http.StatusCreated, asset)
}

// UpdateAsset godoc
// @Summary Actualiza un activo propio
// @Tags assets
// @Security BearerAuth
// @Accept json
// @Produce json
// @Param id path string true "UUID del activo"
// @Param request body models.AssetUpdateRequest true "Cambios"
// @Success 200 {object} models.Asset
// @Router /assets/{id} [patch]
func (a *API) UpdateAsset(c *gin.Context) {
	var request models.AssetUpdateRequest
	if !bindValid(c, a.validate, &request) {
		return
	}
	user, ok := currentUser(c)
	if !ok {
		fail(c, http.StatusUnauthorized, "autenticación requerida", nil)
		return
	}
	asset, err := a.db.UpdateAsset(c.Request.Context(), mustUUID(user.ID), isAdmin(c), c.Param("id"), request)
	if err != nil {
		handleError(c, err)
		return
	}
	respond(c, http.StatusOK, asset)
}

// DeleteAsset godoc
// @Summary Elimina un activo propio
// @Tags assets
// @Security BearerAuth
// @Produce json
// @Param id path string true "UUID del activo"
// @Success 200 {object} map[string]string
// @Router /assets/{id} [delete]
func (a *API) DeleteAsset(c *gin.Context) {
	user, ok := currentUser(c)
	if !ok {
		fail(c, http.StatusUnauthorized, "autenticación requerida", nil)
		return
	}
	if err := a.db.DeleteAsset(c.Request.Context(), mustUUID(user.ID), isAdmin(c), c.Param("id")); err != nil {
		handleError(c, err)
		return
	}
	respond(c, http.StatusOK, gin.H{"message": "activo eliminado"})
}

func mustUUID(value string) uuid.UUID {
	parsed, err := uuid.Parse(value)
	if err != nil {
		return uuid.Nil
	}
	return parsed
}
