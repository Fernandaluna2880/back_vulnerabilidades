package handlers

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"

	"cyberpulse/backend/internal/services"
)

// SSEStream godoc
// @Summary Suscripción Server-Sent Events a alertas en tiempo real
// @Tags events
// @Security BearerAuth
// @Produce text/event-stream
// @Param token query string true "Access token (EventSource no soporta cabeceras)"
// @Success 200 {string} string "flujo SSE"
// @Router /events/stream [get]
func (a *API) SSEStream(c *gin.Context) {
	user, ok := currentUser(c)
	if !ok {
		fail(c, http.StatusUnauthorized, "autenticación requerida", nil)
		return
	}
	flusher, ok := c.Writer.(http.Flusher)
	if !ok {
		fail(c, http.StatusInternalServerError, "streaming no soportado", nil)
		return
	}
	c.Header("Content-Type", "text/event-stream")
	c.Header("Cache-Control", "no-cache, no-transform")
	c.Header("Connection", "keep-alive")
	c.Header("X-Accel-Buffering", "no")

	_, events, unsubscribe := a.hub.SubscribeSSE(mustUUID(user.ID), user.Role)
	defer unsubscribe()

	keepAlive := time.NewTicker(15 * time.Second)
	defer keepAlive.Stop()

	for {
		select {
		case event := <-events:
			payload := string(services.EncodeEvent(event))
			_, _ = fmt.Fprintf(c.Writer, "id: %s\nevent: %s\ndata: %s\n\n", event.ID, event.Type, payload)
			flusher.Flush()
		case <-keepAlive.C:
			_, _ = fmt.Fprint(c.Writer, ": keepalive\n\n")
			flusher.Flush()
		case <-c.Request.Context().Done():
			return
		}
	}
}

// WebSocketStream godoc
// @Summary Suscripción WebSocket a alertas en tiempo real
// @Tags events
// @Security BearerAuth
// @Produce json
// @Success 101 {string} string "upgrade"
// @Router /events/ws [get]
func (a *API) WebSocketStream(c *gin.Context) {
	user, ok := currentUser(c)
	if !ok {
		fail(c, http.StatusUnauthorized, "autenticación requerida", nil)
		return
	}
	upgrader := websocket.Upgrader{
		ReadBufferSize:  1024,
		WriteBufferSize: 4096,
		CheckOrigin: func(r *http.Request) bool {
			return a.originAllowed(r)
		},
	}
	conn, err := upgrader.Upgrade(c.Writer, c.Request, nil)
	if err != nil {
		return
	}
	defer conn.Close()
	conn.SetReadLimit(1024)

	_, unsubscribe := a.hub.SubscribeWebSocket(mustUUID(user.ID), user.Role, conn)
	defer unsubscribe()

	for {
		if _, _, err := conn.ReadMessage(); err != nil {
			return
		}
	}
}

func (a *API) originAllowed(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin == "" {
		return true
	}
	parsed, err := url.Parse(origin)
	if err != nil {
		return false
	}
	if parsed.Host == r.Host {
		return true
	}
	for _, allowed := range a.cfg.CORSOrigins {
		if strings.TrimSpace(allowed) == "*" {
			return true
		}
		allowedURL, err := url.Parse(allowed)
		if err == nil && allowedURL.Host == parsed.Host {
			return true
		}
	}
	return false
}
