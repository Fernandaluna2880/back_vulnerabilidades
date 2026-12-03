package models

import (
	"time"

	"github.com/go-playground/validator/v10"
	"github.com/google/uuid"
)

type Role string

const (
	RoleAdmin   Role = "admin"
	RoleAnalyst Role = "analyst"
	RoleViewer  Role = "viewer"
)

type User struct {
	ID           string    `json:"id"`
	Email        string    `json:"email"`
	FullName     string    `json:"full_name"`
	Role         Role      `json:"role"`
	MFAEnabled   bool      `json:"mfa_enabled"`
	IsActive     bool      `json:"is_active"`
	FailedLogins int       `json:"failed_logins"`
	LockedUntil  time.Time `json:"locked_until,omitempty"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

type Asset struct {
	ID             string    `json:"id"`
	OwnerID        string    `json:"owner_id"`
	Type           string    `json:"type"`
	Value          string    `json:"value"`
	MaskedValue    string    `json:"masked_value"`
	Label          string    `json:"label"`
	Criticality    int       `json:"criticality"`
	Status         string    `json:"status"`
	Tags           []string  `json:"tags"`
	EncryptedValue string    `json:"-"`
	CreatedAt      time.Time `json:"created_at"`
	UpdatedAt      time.Time `json:"updated_at"`
}

type Scan struct {
	ID         string         `json:"id"`
	OwnerID    string         `json:"owner_id"`
	Provider   string         `json:"provider"`
	Target     string         `json:"target"`
	Status     string         `json:"status"`
	RiskScore  float64        `json:"risk_score"`
	Source     string         `json:"source"`
	StartedAt  time.Time      `json:"started_at"`
	FinishedAt time.Time      `json:"finished_at,omitempty"`
	Raw        map[string]any `json:"raw,omitempty"`
	CreatedAt  time.Time      `json:"created_at"`
}

type Finding struct {
	ID          string         `json:"id"`
	ScanID      string         `json:"scan_id"`
	OwnerID     string         `json:"owner_id"`
	Provider    string         `json:"provider"`
	Severity    string         `json:"severity"`
	Title       string         `json:"title"`
	Description string         `json:"description"`
	CVE         string         `json:"cve,omitempty"`
	Score       float64        `json:"score"`
	Status      string         `json:"status"`
	Evidence    map[string]any `json:"evidence,omitempty"`
	CreatedAt   time.Time      `json:"created_at"`
}

type ThreatEvent struct {
	ID         string         `json:"id"`
	OwnerID    string         `json:"owner_id"`
	Source     string         `json:"source"`
	Indicator  string         `json:"indicator"`
	Severity   string         `json:"severity"`
	Title      string         `json:"title"`
	Summary    string         `json:"summary"`
	Confidence float64        `json:"confidence"`
	SourceMode string         `json:"source_mode"`
	IsRead     bool           `json:"is_read"`
	Raw        map[string]any `json:"raw,omitempty"`
	CreatedAt  time.Time      `json:"created_at"`
}

type Incident struct {
	ID          string    `json:"id"`
	OwnerID     string    `json:"owner_id"`
	Title       string    `json:"title"`
	Description string    `json:"description"`
	Severity    string    `json:"severity"`
	Status      string    `json:"status"`
	AssetID     string    `json:"asset_id,omitempty"`
	CreatedBy   string    `json:"created_by"`
	AssignedTo  string    `json:"assigned_to,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
	ResolvedAt  time.Time `json:"resolved_at,omitempty"`
}

type IncidentEvent struct {
	ID         string    `json:"id"`
	IncidentID string    `json:"incident_id"`
	OwnerID    string    `json:"owner_id"`
	ActorID    string    `json:"actor_id"`
	Action     string    `json:"action"`
	Note       string    `json:"note"`
	CreatedAt  time.Time `json:"created_at"`
}

type AuditLog struct {
	ID           string         `json:"id"`
	ActorID      string         `json:"actor_id,omitempty"`
	Action       string         `json:"action"`
	ResourceType string         `json:"resource_type"`
	ResourceID   string         `json:"resource_id,omitempty"`
	IP           string         `json:"ip"`
	UserAgent    string         `json:"user_agent"`
	Metadata     map[string]any `json:"metadata,omitempty"`
	CreatedAt    time.Time      `json:"created_at"`
}

type TrendPoint struct {
	Date      string  `json:"date"`
	Incidents int     `json:"incidents"`
	Scans     int     `json:"scans"`
	Risk      float64 `json:"risk"`
}

type BreakdownPoint struct {
	Name  string  `json:"name"`
	Value float64 `json:"value"`
}

type DashboardMetrics struct {
	RiskScore         float64          `json:"risk_score"`
	OpenIncidents     int              `json:"open_incidents"`
	CriticalFindings  int              `json:"critical_findings"`
	MTTDHours         float64          `json:"mttd_hours"`
	MTTRHours         float64          `json:"mttr_hours"`
	ScansLast7Days    int              `json:"scans_last_7_days"`
	MonitoredAssets   int              `json:"monitored_assets"`
	Trend             []TrendPoint     `json:"trend"`
	SeverityBreakdown []BreakdownPoint `json:"severity_breakdown"`
	ProviderBreakdown []BreakdownPoint `json:"provider_breakdown"`
	RecentThreats     []ThreatEvent    `json:"recent_threats"`
	RecentIncidents   []Incident       `json:"recent_incidents"`
}

type TokenResponse struct {
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
	ExpiresIn   int    `json:"expires_in"`
	MFARequired bool   `json:"mfa_required,omitempty"`
	Challenge   string `json:"challenge_token,omitempty"`
}

type LoginRequest struct {
	Email    string `json:"email" validate:"required,email,max=254"`
	Password string `json:"password" validate:"required,min=8,max=128"`
	Code     string `json:"code,omitempty" validate:"omitempty,len=6,numeric"`
}

type MFAChallengeRequest struct {
	Challenge string `json:"challenge_token" validate:"required"`
	Code      string `json:"code" validate:"required,len=6,numeric"`
}

type MFAEnableRequest struct {
	Code string `json:"code" validate:"required,len=6,numeric"`
}

type MFADisableRequest struct {
	Code     string `json:"code" validate:"required,len=6,numeric"`
	Password string `json:"password" validate:"required,min=8,max=128"`
}

type MFASetupResponse struct {
	Secret       string `json:"secret"`
	URI          string `json:"uri"`
	QRCode       string `json:"qr_code"`
	Instructions string `json:"instructions"`
}

type RegisterRequest struct {
	Email    string `json:"email" validate:"required,email,max=254"`
	Password string `json:"password" validate:"required,strong_password,max=128"`
	FullName string `json:"full_name" validate:"required,min=3,max=120"`
	Role     Role   `json:"role" validate:"required,oneof=admin analyst viewer"`
}

type AssetCreateRequest struct {
	Type        string   `json:"type" validate:"required,oneof=domain ip email url credential"`
	Value       string   `json:"value" validate:"required,max=253"`
	Label       string   `json:"label" validate:"required,min=2,max=120"`
	Criticality int      `json:"criticality" validate:"required,min=1,max=5"`
	Tags        []string `json:"tags" validate:"max=10,dive,max=40"`
}

type AssetUpdateRequest struct {
	Label       *string   `json:"label" validate:"omitempty,min=2,max=120"`
	Criticality *int      `json:"criticality" validate:"omitempty,min=1,max=5"`
	Status      *string   `json:"status" validate:"omitempty,oneof=active monitoring inactive"`
	Tags        *[]string `json:"tags" validate:"omitempty,max=10,dive,max=40"`
}

type ScanRequest struct {
	Target    string   `json:"target" validate:"required,max=253"`
	Providers []string `json:"providers" validate:"required,min=1,max=3,dive,oneof=leakcheck hibp shodan virustotal all"`
}

type ThreatLookupRequest struct {
	Target   string `json:"target" validate:"required,max=253"`
	Provider string `json:"provider" validate:"required,oneof=leakcheck hibp shodan virustotal all"`
}

type IncidentCreateRequest struct {
	Title       string `json:"title" validate:"required,min=5,max=180"`
	Description string `json:"description" validate:"required,min=10,max=5000"`
	Severity    string `json:"severity" validate:"required,oneof=low medium high critical"`
	AssetID     string `json:"asset_id,omitempty" validate:"omitempty,uuid"`
}

type IncidentUpdateRequest struct {
	Title       *string `json:"title" validate:"omitempty,min=5,max=180"`
	Description *string `json:"description" validate:"omitempty,min=10,max=5000"`
	Severity    *string `json:"severity" validate:"omitempty,oneof=low medium high critical"`
	Status      *string `json:"status" validate:"omitempty,oneof=open investigating contained resolved closed"`
	AssignedTo  *string `json:"assigned_to" validate:"omitempty,uuid"`
}

type IncidentEventRequest struct {
	Action string `json:"action" validate:"required,oneof=comment assigned status_changed escalated resolved"`
	Note   string `json:"note" validate:"required,min=2,max=2000"`
}

type UserRoleUpdateRequest struct {
	Role Role `json:"role" validate:"required,oneof=admin analyst viewer"`
}

type UserActiveUpdateRequest struct {
	IsActive bool `json:"is_active"`
}

func isStrongPassword(value string) bool {
	if len(value) < 12 {
		return false
	}
	var hasLower, hasUpper, hasDigit, hasSymbol bool
	for _, char := range value {
		switch {
		case char >= 'a' && char <= 'z':
			hasLower = true
		case char >= 'A' && char <= 'Z':
			hasUpper = true
		case char >= '0' && char <= '9':
			hasDigit = true
		default:
			hasSymbol = true
		}
	}
	return hasLower && hasUpper && hasDigit && hasSymbol
}

func NewValidator() (*validator.Validate, error) {
	validate := validator.New()
	if err := validate.RegisterValidation("uuid", func(fl validator.FieldLevel) bool {
		value := fl.Field().String()
		if value == "" {
			return true
		}
		_, err := uuid.Parse(value)
		return err == nil
	}); err != nil {
		return nil, err
	}
	if err := validate.RegisterValidation("strong_password", func(fl validator.FieldLevel) bool {
		return isStrongPassword(fl.Field().String())
	}); err != nil {
		return nil, err
	}
	return validate, nil
}

func MaskValue(value string) string {
	if len(value) <= 4 {
		return "****"
	}
	if len(value) <= 12 {
		return value[:2] + "****" + value[len(value)-2:]
	}
	return value[:4] + "****" + value[len(value)-4:]
}
