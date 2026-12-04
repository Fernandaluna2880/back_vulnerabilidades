package main

import (
	"context"
	"log"
	"net/http"
	"os/signal"
	"syscall"
	"time"

	"github.com/gin-contrib/cors"
	"github.com/gin-gonic/gin"
	swaggerFiles "github.com/swaggo/files"
	ginSwagger "github.com/swaggo/gin-swagger"

	_ "cyberpulse/backend/docs"
	"cyberpulse/backend/internal/config"
	"cyberpulse/backend/internal/crypto"
	"cyberpulse/backend/internal/database"
	"cyberpulse/backend/internal/handlers"
	"cyberpulse/backend/internal/middleware"
	"cyberpulse/backend/internal/models"
	redisstore "cyberpulse/backend/internal/redis"
	"cyberpulse/backend/internal/services"
)

// @title CyberPulse API
// @version 1.0
// @description Plataforma integral de gestión de vulnerabilidades, monitoreo de credenciales comprometidas, threat intelligence y respuesta a incidentes.
// @contact.name CyberPulse SOC
// @license.name MIT
// @host localhost
// @BasePath /api/v1
// @securityDefinitions.apikey BearerAuth
// @in header
// @name Authorization
// @description Token JWT RS256 con prefijo Bearer.
//
// MAPA RÁPIDO — puntos modificados/localización:
//
//	LeakCheck (brechas)     : internal/services/threat_intel/leakcheck.go
//	VirusTotal              : internal/services/threat_intel/virustotal.go
//	Shodan                  : internal/services/threat_intel/shodan.go
//	2FA / MFA               : internal/crypto/totp.go, internal/services/auth_service.go,
//	                          internal/handlers/auth_handler.go
//	Modo real parcial       : internal/config/config.go (Load + UseSandbox)
func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	cfg, err := config.Load()
	if err != nil {
		log.Fatalf("configuración inválida: %v", err)
	}
	if cfg.AppEnv == "production" {
		gin.SetMode(gin.ReleaseMode)
	}

	db, err := database.New(ctx, cfg)
	if err != nil {
		log.Fatalf("base de datos: %v", err)
	}
	defer db.Close()
	if err := db.Migrate(ctx); err != nil {
		log.Fatalf("migraciones: %v", err)
	}

	aes, err := crypto.NewAESGCM(cfg.AESSecret)
	if err != nil {
		log.Fatalf("cifrado AES: %v", err)
	}
	seedOptions := database.SeedOptions{
		Demo:          cfg.SeedDemoData,
		AdminEmail:    cfg.BootstrapAdminEmail,
		AdminPassword: cfg.BootstrapAdminPassword,
		AdminName:     cfg.BootstrapAdminName,
	}
	if err := db.Seed(ctx, aes, cfg.PasswordPepper, seedOptions); err != nil {
		log.Fatalf("semilla inicial: %v", err)
	}
	if cfg.SandboxMode {
		log.Printf("ADVERTENCIA: SANDBOX_MODE=always; se generarán datos simulados")
	}
	if cfg.SeedDemoData {
		log.Printf("ADVERTENCIA: SEED_DEMO_DATA=true; se cargarán datos de demostración")
	}
	if cfg.ShodanAPIKey == "" {
		log.Printf("aviso: SHODAN_API_KEY vacía; el proveedor shodan fallará en vez de simular datos")
	}
	if cfg.VirusTotalAPIKey == "" {
		log.Printf("aviso: VIRUSTOTAL_API_KEY vacía; el proveedor virustotal fallará en vez de simular datos")
	}

	store, err := redisstore.New(cfg)
	if err != nil {
		log.Fatalf("redis: %v", err)
	}
	defer store.Close()

	jwtManager, err := crypto.NewJWTManager(cfg.JWTPrivateKeyPath, cfg.JWTPublicKeyPath, cfg.AccessTTL)
	if err != nil {
		log.Fatalf("JWT RS256: %v", err)
	}
	validate, err := models.NewValidator()
	if err != nil {
		log.Fatalf("validador: %v", err)
	}

	hub := services.NewRealtimeHub()
	orchestrator := services.NewOrchestrator(cfg)
	authService := services.NewAuthService(cfg, db, store, jwtManager, aes, validate, hub)
	incidentService := services.NewIncidentService(db, hub)
	api := handlers.NewAPI(cfg, db, store, jwtManager, aes, validate, authService, orchestrator, incidentService, hub)

	workers := services.NewAnalysisWorkerPool(cfg, db, store, orchestrator, hub)
	workers.Start(ctx)
	defer workers.Stop()

	router := gin.New()
	router.Use(gin.Logger())
	router.Use(gin.Recovery())
	router.Use(middleware.RequestID())
	router.Use(middleware.SecurityHeaders())
	router.Use(middleware.Sanitize(cfg.MaxRequestBodyBytes))
	router.Use(cors.New(cors.Config{
		AllowOrigins:     cfg.CORSOrigins,
		AllowMethods:     []string{http.MethodGet, http.MethodPost, http.MethodPatch, http.MethodPut, http.MethodDelete, http.MethodOptions},
		AllowHeaders:     []string{"Authorization", "Content-Type", "X-Request-ID"},
		ExposeHeaders:    []string{"X-Request-ID", "X-RateLimit-Limit", "X-RateLimit-Remaining"},
		AllowCredentials: true,
		MaxAge:           12 * time.Hour,
	}))

	router.GET("/healthz", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"status": "ok", "service": "cyberpulse"})
	})
	router.GET("/readyz", func(c *gin.Context) {
		if err := db.Pool.Ping(c.Request.Context()); err != nil {
			c.JSON(http.StatusServiceUnavailable, gin.H{"status": "degraded", "database": "down"})
			return
		}
		if err := store.Raw().Ping(c.Request.Context()).Err(); err != nil {
			c.JSON(http.StatusServiceUnavailable, gin.H{"status": "degraded", "redis": "down"})
			return
		}
		c.JSON(http.StatusOK, gin.H{"status": "ready"})
	})
	router.GET("/swagger/*any", ginSwagger.WrapHandler(swaggerFiles.Handler))

	public := router.Group("/api/v1")
	public.POST("/auth/login", middleware.RateLimit(store, cfg.LoginRateLimit, time.Minute, "login"), api.Login)
	public.POST("/auth/mfa/verify", middleware.RateLimit(store, cfg.LoginRateLimit, time.Minute, "mfa"), api.VerifyMFA)
	public.POST("/auth/refresh", middleware.RateLimit(store, cfg.LoginRateLimit*3, time.Minute, "refresh"), api.RefreshToken)

	protected := router.Group("/api/v1")
	protected.Use(middleware.Auth(jwtManager, store, db))
	protected.Use(middleware.RateLimit(store, cfg.RateLimitPerMinute, time.Minute, "api"))

	authRoutes := protected.Group("/auth")
	authRoutes.GET("/me", api.Me)
	authRoutes.POST("/logout", api.Logout)
	authRoutes.POST("/mfa/setup", api.MFASetup)
	authRoutes.POST("/mfa/enable", api.MFAEnable)
	authRoutes.POST("/mfa/disable", api.MFADisable)
	authRoutes.POST("/register", middleware.RequireRole(models.RoleAdmin), api.Register)

	assetRoutes := protected.Group("/assets")
	assetRoutes.GET("", middleware.RequireRole(models.RoleAdmin, models.RoleAnalyst, models.RoleViewer), api.ListAssets)
	assetRoutes.GET("/:id", middleware.RequireRole(models.RoleAdmin, models.RoleAnalyst, models.RoleViewer), api.GetAsset)
	assetRoutes.POST("", middleware.RequireRole(models.RoleAdmin, models.RoleAnalyst), api.CreateAsset)
	assetRoutes.PATCH("/:id", middleware.RequireRole(models.RoleAdmin, models.RoleAnalyst), api.UpdateAsset)
	assetRoutes.DELETE("/:id", middleware.RequireRole(models.RoleAdmin, models.RoleAnalyst), api.DeleteAsset)

	scanRoutes := protected.Group("/scans")
	scanRoutes.POST("/lookup", middleware.RequireRole(models.RoleAdmin, models.RoleAnalyst, models.RoleViewer), api.QuickLookup)
	scanRoutes.GET("", middleware.RequireRole(models.RoleAdmin, models.RoleAnalyst, models.RoleViewer), api.ListScans)
	scanRoutes.GET("/:id", middleware.RequireRole(models.RoleAdmin, models.RoleAnalyst, models.RoleViewer), api.GetScan)
	scanRoutes.POST("", middleware.RequireRole(models.RoleAdmin, models.RoleAnalyst), api.TriggerScan)

	threatRoutes := protected.Group("/threats")
	threatRoutes.GET("", middleware.RequireRole(models.RoleAdmin, models.RoleAnalyst, models.RoleViewer), api.ListThreatEvents)
	threatRoutes.PATCH("/:id/read", middleware.RequireRole(models.RoleAdmin, models.RoleAnalyst), api.MarkThreatRead)

	incidentRoutes := protected.Group("/incidents")
	incidentRoutes.GET("", middleware.RequireRole(models.RoleAdmin, models.RoleAnalyst, models.RoleViewer), api.ListIncidents)
	incidentRoutes.GET("/:id", middleware.RequireRole(models.RoleAdmin, models.RoleAnalyst, models.RoleViewer), api.GetIncident)
	incidentRoutes.POST("", middleware.RequireRole(models.RoleAdmin, models.RoleAnalyst), api.CreateIncident)
	incidentRoutes.PATCH("/:id", middleware.RequireRole(models.RoleAdmin, models.RoleAnalyst), api.UpdateIncident)
	incidentRoutes.POST("/:id/events", middleware.RequireRole(models.RoleAdmin, models.RoleAnalyst), api.AddIncidentEvent)
	incidentRoutes.POST("/:id/resolve", middleware.RequireRole(models.RoleAdmin, models.RoleAnalyst), api.ResolveIncident)
	incidentRoutes.DELETE("/:id", middleware.RequireRole(models.RoleAdmin, models.RoleAnalyst), api.DeleteIncident)

	protected.GET("/metrics/dashboard", middleware.RequireRole(models.RoleAdmin, models.RoleAnalyst, models.RoleViewer), api.DashboardMetrics)

	eventRoutes := protected.Group("/events")
	eventRoutes.GET("/stream", middleware.RequireRole(models.RoleAdmin, models.RoleAnalyst, models.RoleViewer), api.SSEStream)
	eventRoutes.GET("/ws", middleware.RequireRole(models.RoleAdmin, models.RoleAnalyst, models.RoleViewer), api.WebSocketStream)

	userRoutes := protected.Group("/users")
	userRoutes.Use(middleware.RequireRole(models.RoleAdmin))
	userRoutes.GET("", api.ListUsers)
	userRoutes.POST("", api.CreateUser)
	userRoutes.GET("/audit", api.ListAuditLogs)
	userRoutes.PATCH("/:id/role", api.UpdateUserRole)
	userRoutes.PATCH("/:id/active", api.UpdateUserActive)

	server := &http.Server{
		Addr:              ":" + cfg.AppPort,
		Handler:           router,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	go func() {
		log.Printf("CyberPulse API escuchando en :%s (sandbox=%t)", cfg.AppPort, cfg.SandboxMode)
		if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("servidor HTTP: %v", err)
		}
	}()

	<-ctx.Done()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := server.Shutdown(shutdownCtx); err != nil {
		log.Printf("cierre graceful: %v", err)
	}
}
