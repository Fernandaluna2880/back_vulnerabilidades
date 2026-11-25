package middleware

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"regexp"
	"strings"

	"github.com/gin-gonic/gin"
)

var (
	scriptTagPattern     = regexp.MustCompile(`(?is)<script[^>]*>.*?</script>`)
	dangerousAttrPattern = regexp.MustCompile(`(?i)\son[a-z]+\s*=\s*("[^"]*"|'[^']*'|[^\s>]+)`)
	jsSchemePattern      = regexp.MustCompile(`(?i)javascript:`)
	sqlInjectionPattern  = regexp.MustCompile(`(?i)(union\s+select|\bor\s+1\s*=\s*1\b|;\s*drop\s+table|'\s*or\s*')`)
)

var sensitiveKeys = map[string]bool{
	"password":         true,
	"current_password": true,
	"new_password":     true,
	"secret":           true,
	"code":             true,
}

func Sanitize(maxBytes int64) gin.HandlerFunc {
	return func(c *gin.Context) {
		if !strings.Contains(c.GetHeader("Content-Type"), "application/json") {
			c.Next()
			return
		}
		if c.Request.Body == nil {
			c.Next()
			return
		}

		limited := io.LimitReader(c.Request.Body, maxBytes+1)
		body, err := io.ReadAll(limited)
		if err != nil {
			c.AbortWithStatusJSON(http.StatusBadRequest, gin.H{"error": "cuerpo de solicitud inválido"})
			return
		}
		if int64(len(body)) > maxBytes {
			c.AbortWithStatusJSON(http.StatusRequestEntityTooLarge, gin.H{"error": "cuerpo de solicitud demasiado grande"})
			return
		}
		_ = c.Request.Body.Close()
		if len(bytes.TrimSpace(body)) == 0 {
			c.Next()
			return
		}

		var payload any
		if err := json.Unmarshal(body, &payload); err != nil {
			c.AbortWithStatusJSON(http.StatusBadRequest, gin.H{"error": "JSON malformado"})
			return
		}

		rejected := false
		cleaned := sanitizeValue(payload, "", &rejected)
		if rejected {
			c.AbortWithStatusJSON(http.StatusBadRequest, gin.H{"error": "patrón de inyección detectado"})
			return
		}

		encoded, err := json.Marshal(cleaned)
		if err != nil {
			c.AbortWithStatusJSON(http.StatusBadRequest, gin.H{"error": "no se pudo procesar la solicitud"})
			return
		}
		c.Request.Body = io.NopCloser(bytes.NewReader(encoded))
		c.Request.ContentLength = int64(len(encoded))
		c.Next()
	}
}

func sanitizeValue(value any, key string, rejected *bool) any {
	switch typed := value.(type) {
	case map[string]any:
		for mapKey, item := range typed {
			typed[mapKey] = sanitizeValue(item, strings.ToLower(mapKey), rejected)
		}
		return typed
	case []any:
		for index, item := range typed {
			typed[index] = sanitizeValue(item, key, rejected)
		}
		return typed
	case string:
		if sensitiveKeys[key] {
			return typed
		}
		if sqlInjectionPattern.MatchString(typed) {
			*rejected = true
			return ""
		}
		result := scriptTagPattern.ReplaceAllString(typed, "")
		result = dangerousAttrPattern.ReplaceAllString(result, "")
		result = jsSchemePattern.ReplaceAllString(result, "")
		return strings.TrimSpace(result)
	default:
		return value
	}
}
