package middleware

import (
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"

	"cyberpulse/backend/internal/crypto"
	"cyberpulse/backend/internal/database"
	redisstore "cyberpulse/backend/internal/redis"
)

func Auth(jwtManager *crypto.JWTManager, store *redisstore.Client, db *database.DB) gin.HandlerFunc {
	return func(c *gin.Context) {
		token := extractToken(c)
		if token == "" {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "token de acceso requerido"})
			return
		}
		claims, err := jwtManager.ParseAccess(token)
		if err != nil {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "token inválido o expirado"})
			return
		}
		blacklisted, err := store.IsBlacklisted(c.Request.Context(), claims.ID)
		if err != nil {
			c.AbortWithStatusJSON(http.StatusServiceUnavailable, gin.H{"error": "no se pudo validar la sesión"})
			return
		}
		if blacklisted {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "sesión revocada"})
			return
		}
		user, err := db.GetUserByID(c.Request.Context(), claims.Subject)
		if err != nil || !user.IsActive {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "usuario inactivo o inexistente"})
			return
		}
		SetCurrentUser(c, user)
		c.Next()
	}
}

func extractToken(c *gin.Context) string {
	header := c.GetHeader("Authorization")
	if len(header) > 7 && strings.EqualFold(header[:7], "Bearer ") {
		return strings.TrimSpace(header[7:])
	}
	if strings.HasPrefix(c.Request.URL.Path, "/api/v1/events/") {
		return c.Query("token")
	}
	return ""
}
