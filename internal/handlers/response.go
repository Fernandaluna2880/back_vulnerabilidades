package handlers

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
	validator "github.com/go-playground/validator/v10"

	"cyberpulse/backend/internal/middleware"
	"cyberpulse/backend/internal/models"
)

func currentUser(c *gin.Context) (*models.User, bool) {
	return middleware.CurrentUser(c)
}

func isAdmin(c *gin.Context) bool {
	return middleware.IsAdmin(c)
}

func respond(c *gin.Context, status int, data any) {
	c.JSON(status, data)
}

func fail(c *gin.Context, status int, message string, details any) {
	body := gin.H{"error": message}
	if details != nil {
		body["details"] = details
	}
	c.AbortWithStatusJSON(status, body)
}

func validationMessages(err error) []string {
	var invalid *validator.InvalidValidationError
	if errors.As(err, &invalid) {
		return []string{"solicitud inválida"}
	}
	var validationErrors validator.ValidationErrors
	if !errors.As(err, &validationErrors) {
		return []string{err.Error()}
	}
	messages := make([]string, 0, len(validationErrors))
	for _, fieldError := range validationErrors {
		messages = append(messages, fmt.Sprintf("%s: falla la regla %s", fieldError.Field(), fieldError.Tag()))
	}
	return messages
}

func bindValid(c *gin.Context, validate *validator.Validate, request any) bool {
	if err := c.ShouldBindJSON(request); err != nil {
		fail(c, http.StatusBadRequest, "JSON inválido", err.Error())
		return false
	}
	if err := validate.Struct(request); err != nil {
		fail(c, http.StatusUnprocessableEntity, "validación fallida", validationMessages(err))
		return false
	}
	return true
}

func serviceError(err error) (int, string) {
	switch {
	case errors.Is(err, models.ErrNotFound):
		return http.StatusNotFound, "recurso no encontrado"
	case errors.Is(err, models.ErrForbidden):
		return http.StatusForbidden, "acceso denegado"
	case errors.Is(err, models.ErrConflict):
		return http.StatusConflict, "conflicto con el estado actual"
	case errors.Is(err, models.ErrInvalidCredentials):
		return http.StatusUnauthorized, "credenciales inválidas"
	case errors.Is(err, models.ErrMFARequired):
		return http.StatusUnauthorized, "se requiere MFA"
	case errors.Is(err, models.ErrTokenReuse), errors.Is(err, models.ErrTokenExpired), errors.Is(err, models.ErrUnauthorized):
		return http.StatusUnauthorized, "sesión inválida o expirada"
	default:
		return http.StatusInternalServerError, "error interno del servidor"
	}
}

func handleError(c *gin.Context, err error) {
	status, message := serviceError(err)
	fail(c, status, message, nil)
}

func pagination(c *gin.Context) (int, int) {
	limit, err := strconv.Atoi(c.DefaultQuery("limit", "50"))
	if err != nil || limit < 1 || limit > 200 {
		limit = 50
	}
	offset, err := strconv.Atoi(c.DefaultQuery("offset", "0"))
	if err != nil || offset < 0 {
		offset = 0
	}
	return limit, offset
}

func clientInfo(c *gin.Context) (string, string) {
	ip := c.ClientIP()
	if forwarded := c.GetHeader("X-Forwarded-For"); forwarded != "" {
		ip = strings.TrimSpace(strings.Split(forwarded, ",")[0])
	}
	return ip, c.GetHeader("User-Agent")
}

func actorID(c *gin.Context) string {
	user, ok := currentUser(c)
	if !ok {
		return ""
	}
	return user.ID
}
