package services

import (
	"encoding/json"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/gorilla/websocket"

	"cyberpulse/backend/internal/models"
)

type RealtimeEvent struct {
	ID        string    `json:"id"`
	Type      string    `json:"type"`
	Title     string    `json:"title"`
	Message   string    `json:"message"`
	Severity  string    `json:"severity"`
	Data      any       `json:"data,omitempty"`
	UserID    uuid.UUID `json:"-"`
	Timestamp time.Time `json:"timestamp"`
}

type subscriber struct {
	id      string
	userID  uuid.UUID
	role    models.Role
	events  chan RealtimeEvent
	conn    *websocket.Conn
	writeMu sync.Mutex
}

type RealtimeHub struct {
	mu       sync.RWMutex
	sequence uint64
	byID     map[string]*subscriber
	byUser   map[uuid.UUID]map[string]*subscriber
	byRole   map[models.Role]map[string]*subscriber
}

func NewRealtimeHub() *RealtimeHub {
	return &RealtimeHub{
		byID:   make(map[string]*subscriber),
		byUser: make(map[uuid.UUID]map[string]*subscriber),
		byRole: make(map[models.Role]map[string]*subscriber),
	}
}

func (h *RealtimeHub) SubscribeSSE(userID uuid.UUID, role models.Role) (string, <-chan RealtimeEvent, func()) {
	sub := &subscriber{
		id:     uuid.NewString(),
		userID: userID,
		role:   role,
		events: make(chan RealtimeEvent, 64),
	}
	h.register(sub)
	return sub.id, sub.events, func() { h.Unsubscribe(sub.id) }
}

func (h *RealtimeHub) SubscribeWebSocket(userID uuid.UUID, role models.Role, conn *websocket.Conn) (string, func()) {
	sub := &subscriber{
		id:     uuid.NewString(),
		userID: userID,
		role:   role,
		conn:   conn,
	}
	h.register(sub)
	return sub.id, func() { h.Unsubscribe(sub.id) }
}

func (h *RealtimeHub) register(sub *subscriber) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.byID[sub.id] = sub
	if h.byUser[sub.userID] == nil {
		h.byUser[sub.userID] = make(map[string]*subscriber)
	}
	h.byUser[sub.userID][sub.id] = sub
	if h.byRole[sub.role] == nil {
		h.byRole[sub.role] = make(map[string]*subscriber)
	}
	h.byRole[sub.role][sub.id] = sub
}

func (h *RealtimeHub) Unsubscribe(id string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	sub, exists := h.byID[id]
	if !exists {
		return
	}
	delete(h.byID, id)
	delete(h.byUser[sub.userID], id)
	if len(h.byUser[sub.userID]) == 0 {
		delete(h.byUser, sub.userID)
	}
	delete(h.byRole[sub.role], id)
	if len(h.byRole[sub.role]) == 0 {
		delete(h.byRole, sub.role)
	}
}

func (h *RealtimeHub) Publish(event RealtimeEvent) {
	if event.ID == "" {
		event.ID = uuid.NewString()
	}
	if event.Timestamp.IsZero() {
		event.Timestamp = time.Now().UTC()
	}
	atomic.AddUint64(&h.sequence, 1)

	h.mu.RLock()
	targets := make(map[string]*subscriber)
	if event.UserID != uuid.Nil {
		for _, sub := range h.byUser[event.UserID] {
			targets[sub.id] = sub
		}
	}
	for role := range h.byRole {
		if role == models.RoleAdmin || role == models.RoleAnalyst {
			for id, sub := range h.byRole[role] {
				targets[id] = sub
			}
		}
	}
	subs := make([]*subscriber, 0, len(targets))
	for _, sub := range targets {
		subs = append(subs, sub)
	}
	h.mu.RUnlock()

	for _, sub := range subs {
		h.deliver(sub, event)
	}
}

func (h *RealtimeHub) PublishToUser(userID uuid.UUID, event RealtimeEvent) {
	if event.ID == "" {
		event.ID = uuid.NewString()
	}
	if event.Timestamp.IsZero() {
		event.Timestamp = time.Now().UTC()
	}
	h.mu.RLock()
	subs := make([]*subscriber, 0, len(h.byUser[userID]))
	for _, sub := range h.byUser[userID] {
		subs = append(subs, sub)
	}
	h.mu.RUnlock()
	for _, sub := range subs {
		h.deliver(sub, event)
	}
}

func (h *RealtimeHub) PublishToRole(role models.Role, event RealtimeEvent) {
	if event.ID == "" {
		event.ID = uuid.NewString()
	}
	if event.Timestamp.IsZero() {
		event.Timestamp = time.Now().UTC()
	}
	h.mu.RLock()
	subs := make([]*subscriber, 0, len(h.byRole[role]))
	for _, sub := range h.byRole[role] {
		subs = append(subs, sub)
	}
	h.mu.RUnlock()
	for _, sub := range subs {
		h.deliver(sub, event)
	}
}

func (h *RealtimeHub) deliver(sub *subscriber, event RealtimeEvent) {
	if sub.conn != nil {
		sub.writeMu.Lock()
		_ = sub.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
		err := sub.conn.WriteJSON(event)
		sub.writeMu.Unlock()
		if err != nil {
			h.Unsubscribe(sub.id)
		}
		return
	}
	select {
	case sub.events <- event:
	default:
	}
}

func EncodeEvent(event RealtimeEvent) []byte {
	raw, err := json.Marshal(event)
	if err != nil {
		return []byte(`{"type":"error"}`)
	}
	return raw
}
