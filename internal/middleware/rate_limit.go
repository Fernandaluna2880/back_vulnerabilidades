package middleware

import (
	"net/http"
	"strconv"
	"time"

	"github.com/gin-gonic/gin"

	redisstore "cyberpulse/backend/internal/redis"
)

func RateLimit(store *redisstore.Client, limit int, window time.Duration, prefix string) gin.HandlerFunc {
	return func(c *gin.Context) {
		path := c.FullPath()
		if path == "" {
			path = c.Request.URL.Path
		}
		key := prefix + ":" + c.ClientIP() + ":" + path
		allowed, remaining, err := store.Allow(c.Request.Context(), key, limit, window)
		if err != nil {
			c.Next()
			return
		}
		c.Header("X-RateLimit-Limit", strconv.Itoa(limit))
		c.Header("X-RateLimit-Remaining", strconv.Itoa(remaining))
		if !allowed {
			c.Header("Retry-After", strconv.Itoa(int(window/time.Second)))
			c.AbortWithStatusJSON(http.StatusTooManyRequests, gin.H{"error": "límite de solicitudes excedido"})
			return
		}
		c.Next()
	}
}
