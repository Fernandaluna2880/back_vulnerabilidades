package handlers

import (
	"errors"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	validator "github.com/go-playground/validator/v10"

	"cyberpulse/backend/internal/models"
)

// POST /auth/mfa/verify (público), POST /auth/mfa/setup, /auth/mfa/enable, /auth/mfa/disable.
const refreshCookieName = "cyberpulse_refresh"

func (a *API) setRefreshCookie(c *gin.Context, token string) {
	secure := strings.EqualFold(a.cfg.AppEnv, "production")
	c.SetSameSite(http.SameSiteStrictMode)
	c.SetCookie(refreshCookieName, token, int(a.cfg.RefreshTTL.Seconds()), "/api/v1/auth", "", secure, true)
}

func (a *API) clearRefreshCookie(c *gin.Context) {
	secure := strings.EqualFold(a.cfg.AppEnv, "production")
	c.SetSameSite(http.SameSiteStrictMode)
	c.SetCookie(refreshCookieName, "", -1, "/api/v1/auth", "", secure, true)
}

func (a *API) handleAuthError(c *gin.Context, err error) {
	var validationErrors validator.ValidationErrors
	if errors.As(err, &validationErrors) {
		fail(c, http.StatusUnprocessableEntity, "validación fallida", validationMessages(err))
		return
	}
	handleError(c, err)
}

func (a *API) accessJTI(c *gin.Context) string {
	header := c.GetHeader("Authorization")
	if len(header) < 8 {
		return ""
	}
	claims, err := a.jwt.ParseAccess(strings.TrimSpace(header[7:]))
	if err != nil {
		return ""
	}
	return claims.ID
}

// Login godoc
// @Summary Autentica un usuario y emite un access token RS256
// @Description Valida credenciales con Argon2id. Si MFA está activo devuelve un challenge en lugar del token.
// @Tags auth
// @Accept json
// @Produce json
// @Param request body models.LoginRequest true "Credenciales"
// @Success 200 {object} models.TokenResponse
// @Failure 401 {object} map[string]string
// @Failure 422 {object} map[string]any
// @Router /auth/login [post]
func (a *API) Login(c *gin.Context) {
	var request models.LoginRequest
	if !bindValid(c, a.validate, &request) {
		return
	}
	ip, userAgent := clientInfo(c)
	result, err := a.auth.Login(c.Request.Context(), request, ip, userAgent)
	if err != nil {
		a.handleAuthError(c, err)
		return
	}
	if !result.Response.MFARequired {
		a.setRefreshCookie(c, result.RefreshToken)
	}
	respond(c, http.StatusOK, result.Response)
}

// VerifyMFA godoc
// @Summary Verifica el código TOTP de un challenge MFA
// @Tags auth
// @Accept json
// @Produce json
// @Param request body models.MFAChallengeRequest true "Challenge y código TOTP"
// @Success 200 {object} models.TokenResponse
// @Failure 401 {object} map[string]string
// @Router /auth/mfa/verify [post]
func (a *API) VerifyMFA(c *gin.Context) {
	var request models.MFAChallengeRequest
	if !bindValid(c, a.validate, &request) {
		return
	}
	ip, userAgent := clientInfo(c)
	result, err := a.auth.VerifyMFAChallenge(c.Request.Context(), request, ip, userAgent)
	if err != nil {
		a.handleAuthError(c, err)
		return
	}
	a.setRefreshCookie(c, result.RefreshToken)
	respond(c, http.StatusOK, result.Response)
}

// RefreshToken godoc
// @Summary Rota el refresh token y emite un nuevo access token
// @Description Detecta reuso de refresh tokens y revoca toda la familia de sesión.
// @Tags auth
// @Produce json
// @Success 200 {object} models.TokenResponse
// @Failure 401 {object} map[string]string
// @Router /auth/refresh [post]
func (a *API) RefreshToken(c *gin.Context) {
	token, err := c.Cookie(refreshCookieName)
	if err != nil || token == "" {
		fail(c, http.StatusUnauthorized, "refresh token no disponible", nil)
		return
	}
	ip, userAgent := clientInfo(c)
	result, err := a.auth.Refresh(c.Request.Context(), token, ip, userAgent)
	if err != nil {
		a.handleAuthError(c, err)
		return
	}
	a.setRefreshCookie(c, result.RefreshToken)
	respond(c, http.StatusOK, result.Response)
}

// Logout godoc
// @Summary Cierra la sesión y revoca la familia de refresh tokens
// @Tags auth
// @Security BearerAuth
// @Produce json
// @Success 200 {object} map[string]string
// @Router /auth/logout [post]
func (a *API) Logout(c *gin.Context) {
	token, _ := c.Cookie(refreshCookieName)
	user, _ := currentUser(c)
	userID := ""
	if user != nil {
		userID = user.ID
	}
	ip, userAgent := clientInfo(c)
	if err := a.auth.Logout(c.Request.Context(), token, a.accessJTI(c), userID, ip, userAgent); err != nil {
		a.handleAuthError(c, err)
		return
	}
	a.clearRefreshCookie(c)
	respond(c, http.StatusOK, gin.H{"message": "sesión cerrada"})
}

// Me godoc
// @Summary Devuelve el usuario autenticado
// @Tags auth
// @Security BearerAuth
// @Produce json
// @Success 200 {object} models.User
// @Router /auth/me [get]
func (a *API) Me(c *gin.Context) {
	user, ok := currentUser(c)
	if !ok {
		fail(c, http.StatusUnauthorized, "autenticación requerida", nil)
		return
	}
	respond(c, http.StatusOK, user)
}

// MFASetup godoc
// @Summary Genera un secreto TOTP y su código QR
// @Tags auth
// @Security BearerAuth
// @Produce json
// @Success 200 {object} models.MFASetupResponse
// @Router /auth/mfa/setup [post]
func (a *API) MFASetup(c *gin.Context) {
	user, ok := currentUser(c)
	if !ok {
		fail(c, http.StatusUnauthorized, "autenticación requerida", nil)
		return
	}
	result, err := a.auth.SetupMFA(c.Request.Context(), user.ID)
	if err != nil {
		a.handleAuthError(c, err)
		return
	}
	respond(c, http.StatusOK, result)
}

// MFAEnable godoc
// @Summary Activa MFA tras validar un código TOTP
// @Tags auth
// @Security BearerAuth
// @Accept json
// @Produce json
// @Param request body models.MFAEnableRequest true "Código TOTP"
// @Success 200 {object} map[string]string
// @Router /auth/mfa/enable [post]
func (a *API) MFAEnable(c *gin.Context) {
	var request models.MFAEnableRequest
	if !bindValid(c, a.validate, &request) {
		return
	}
	user, ok := currentUser(c)
	if !ok {
		fail(c, http.StatusUnauthorized, "autenticación requerida", nil)
		return
	}
	if err := a.auth.EnableMFA(c.Request.Context(), user.ID, request.Code); err != nil {
		a.handleAuthError(c, err)
		return
	}
	respond(c, http.StatusOK, gin.H{"message": "MFA activado"})
}

// MFADisable godoc
// @Summary Desactiva MFA validando contraseña y TOTP
// @Tags auth
// @Security BearerAuth
// @Accept json
// @Produce json
// @Param request body models.MFADisableRequest true "Contraseña y código TOTP"
// @Success 200 {object} map[string]string
// @Router /auth/mfa/disable [post]
func (a *API) MFADisable(c *gin.Context) {
	var request models.MFADisableRequest
	if !bindValid(c, a.validate, &request) {
		return
	}
	user, ok := currentUser(c)
	if !ok {
		fail(c, http.StatusUnauthorized, "autenticación requerida", nil)
		return
	}
	ip, userAgent := clientInfo(c)
	if err := a.auth.DisableMFA(c.Request.Context(), user.ID, request.Code, request.Password, ip, userAgent); err != nil {
		a.handleAuthError(c, err)
		return
	}
	respond(c, http.StatusOK, gin.H{"message": "MFA desactivado"})
}

// Register godoc
// @Summary Crea un usuario (solo administrador)
// @Tags auth
// @Security BearerAuth
// @Accept json
// @Produce json
// @Param request body models.RegisterRequest true "Datos del usuario"
// @Success 201 {object} models.User
// @Router /auth/register [post]
func (a *API) Register(c *gin.Context) {
	var request models.RegisterRequest
	if !bindValid(c, a.validate, &request) {
		return
	}
	ip, userAgent := clientInfo(c)
	user, err := a.auth.Register(c.Request.Context(), request, actorID(c), ip, userAgent)
	if err != nil {
		a.handleAuthError(c, err)
		return
	}
	respond(c, http.StatusCreated, user)
}
