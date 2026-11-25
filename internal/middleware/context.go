package middleware

import (
	"github.com/gin-gonic/gin"

	"cyberpulse/backend/internal/models"
)

type contextKey string

const userContextKey contextKey = "cyberpulse:user"

func SetCurrentUser(c *gin.Context, user *models.User) {
	c.Set(string(userContextKey), user)
}

func CurrentUser(c *gin.Context) (*models.User, bool) {
	value, exists := c.Get(string(userContextKey))
	if !exists {
		return nil, false
	}
	user, ok := value.(*models.User)
	return user, ok
}

func IsAdmin(c *gin.Context) bool {
	user, ok := CurrentUser(c)
	return ok && user.Role == models.RoleAdmin
}
