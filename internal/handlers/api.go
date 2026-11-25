package handlers

import (
	"github.com/go-playground/validator/v10"

	"cyberpulse/backend/internal/config"
	"cyberpulse/backend/internal/crypto"
	"cyberpulse/backend/internal/database"
	redisstore "cyberpulse/backend/internal/redis"
	"cyberpulse/backend/internal/services"
)

type API struct {
	cfg       *config.Config
	db        *database.DB
	store     *redisstore.Client
	jwt       *crypto.JWTManager
	aes       *crypto.AESGCM
	validate  *validator.Validate
	auth      *services.AuthService
	orch      *services.Orchestrator
	incidents *services.IncidentService
	hub       *services.RealtimeHub
}

func NewAPI(cfg *config.Config, db *database.DB, store *redisstore.Client, jwtManager *crypto.JWTManager,
	aes *crypto.AESGCM, validate *validator.Validate, auth *services.AuthService, orch *services.Orchestrator,
	incidents *services.IncidentService, hub *services.RealtimeHub) *API {
	return &API{
		cfg: cfg, db: db, store: store, jwt: jwtManager, aes: aes, validate: validate,
		auth: auth, orch: orch, incidents: incidents, hub: hub,
	}
}
