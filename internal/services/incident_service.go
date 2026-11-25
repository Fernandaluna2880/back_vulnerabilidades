package services

import (
	"context"
	"time"

	"github.com/google/uuid"

	"cyberpulse/backend/internal/database"
	"cyberpulse/backend/internal/models"
)

type IncidentService struct {
	db  *database.DB
	hub *RealtimeHub
}

func NewIncidentService(db *database.DB, hub *RealtimeHub) *IncidentService {
	return &IncidentService{db: db, hub: hub}
}

func (s *IncidentService) Create(ctx context.Context, ownerID, actorID uuid.UUID, req models.IncidentCreateRequest, ip, userAgent string) (*models.Incident, error) {
	incident, err := s.db.CreateIncident(ctx, ownerID, actorID, req)
	if err != nil {
		return nil, err
	}
	_ = s.db.AddIncidentEvent(ctx, mustUUID(incident.ID), ownerID, actorID, "comment", "Incidente creado desde el panel SOC.")
	_ = s.db.CreateAuditLog(ctx, actorID, "incident.created", "incident", incident.ID, ip, userAgent,
		map[string]any{"severity": req.Severity})
	s.hub.Publish(RealtimeEvent{
		Type: "incident_created", Title: "Nuevo incidente", Message: incident.Title,
		Severity: incident.Severity, UserID: ownerID,
		Data: map[string]any{"incident_id": incident.ID},
	})
	return incident, nil
}

func (s *IncidentService) Update(ctx context.Context, ownerID uuid.UUID, admin bool, actorID uuid.UUID, id string, req models.IncidentUpdateRequest, ip, userAgent string) (*models.Incident, error) {
	incident, err := s.db.GetIncident(ctx, ownerID, admin, id)
	if err != nil {
		return nil, err
	}
	updated, err := s.db.UpdateIncident(ctx, ownerID, admin, id, req)
	if err != nil {
		return nil, err
	}
	if req.Status != nil && *req.Status != incident.Status {
		_ = s.db.AddIncidentEvent(ctx, mustUUID(updated.ID), mustUUID(updated.OwnerID), actorID,
			"status_changed", "Estado actualizado de "+incident.Status+" a "+*req.Status+".")
	}
	_ = s.db.CreateAuditLog(ctx, actorID, "incident.updated", "incident", id, ip, userAgent, map[string]any{})
	s.hub.PublishToUser(ownerID, RealtimeEvent{
		Type: "incident_updated", Title: "Incidente actualizado", Message: updated.Title,
		Severity: updated.Severity, UserID: ownerID,
		Data: map[string]any{"incident_id": updated.ID, "status": updated.Status},
	})
	return updated, nil
}

func (s *IncidentService) AddEvent(ctx context.Context, ownerID, actorID uuid.UUID, incidentID string, req models.IncidentEventRequest) (*models.IncidentEvent, error) {
	incident, err := s.db.GetIncident(ctx, ownerID, false, incidentID)
	if err != nil {
		return nil, err
	}
	if err := s.db.AddIncidentEvent(ctx, mustUUID(incident.ID), ownerID, actorID, req.Action, req.Note); err != nil {
		return nil, err
	}
	events, err := s.db.ListIncidentEvents(ctx, ownerID, false, incidentID)
	if err != nil || len(events) == 0 {
		return nil, models.ErrNotFound
	}
	event := events[len(events)-1]
	s.hub.PublishToUser(ownerID, RealtimeEvent{
		Type: "incident_event", Title: "Nueva entrada en bitácora", Message: req.Note,
		Severity: incident.Severity, UserID: ownerID,
		Data: map[string]any{"incident_id": incidentID},
	})
	return &event, nil
}

func (s *IncidentService) Delete(ctx context.Context, ownerID uuid.UUID, admin bool, actorID uuid.UUID, id, ip, userAgent string) error {
	if err := s.db.DeleteIncident(ctx, ownerID, admin, id); err != nil {
		return err
	}
	_ = s.db.CreateAuditLog(ctx, actorID, "incident.deleted", "incident", id, ip, userAgent, map[string]any{})
	return nil
}

func (s *IncidentService) Resolve(ctx context.Context, ownerID uuid.UUID, admin bool, actorID uuid.UUID, id, note, ip, userAgent string) (*models.Incident, error) {
	status := "resolved"
	req := models.IncidentUpdateRequest{Status: &status}
	incident, err := s.Update(ctx, ownerID, admin, actorID, id, req, ip, userAgent)
	if err != nil {
		return nil, err
	}
	if note != "" {
		_ = s.db.AddIncidentEvent(ctx, mustUUID(incident.ID), mustUUID(incident.OwnerID), actorID, "resolved", note)
	}
	return incident, nil
}

func incidentTimestamp() time.Time {
	return time.Now().UTC()
}
