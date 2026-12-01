package services


// SetupMFA (genera secreto+QR), EnableMFA, DisableMFA y verifyCode (login con código).
// El secreto TOTP se cifra con AES-256-GCM en BD y cada código se consume una sola vez en Redis.

import (
	"context"
	"time"

	"github.com/go-playground/validator/v10"
	"github.com/google/uuid"

	"cyberpulse/backend/internal/config"
	"cyberpulse/backend/internal/crypto"
	"cyberpulse/backend/internal/database"
	"cyberpulse/backend/internal/models"
	redisstore "cyberpulse/backend/internal/redis"
)

type AuthService struct {
	cfg      *config.Config
	db       *database.DB
	store    *redisstore.Client
	jwt      *crypto.JWTManager
	aes      *crypto.AESGCM
	validate *validator.Validate
	hub      *RealtimeHub
}

type session struct {
	Response     *models.TokenResponse
	RefreshToken string
	FamilyID     string
}

func NewAuthService(cfg *config.Config, db *database.DB, store *redisstore.Client, jwtManager *crypto.JWTManager,
	aes *crypto.AESGCM, validate *validator.Validate, hub *RealtimeHub) *AuthService {
	return &AuthService{cfg: cfg, db: db, store: store, jwt: jwtManager, aes: aes, validate: validate, hub: hub}
}

func (s *AuthService) Login(ctx context.Context, req models.LoginRequest, ip, userAgent string) (*session, error) {
	if err := s.validate.Struct(req); err != nil {
		return nil, err
	}
	user, hash, err := s.db.GetUserByEmail(ctx, req.Email)
	if err != nil {
		return nil, models.ErrInvalidCredentials
	}
	if !user.IsActive {
		return nil, models.ErrForbidden
	}
	if !user.LockedUntil.IsZero() && user.LockedUntil.After(time.Now()) {
		return nil, models.ErrForbidden
	}
	if !crypto.VerifyPassword(req.Password, s.cfg.PasswordPepper, hash) {
		failed := user.FailedLogins + 1
		var locked time.Time
		if failed >= 5 {
			locked = time.Now().Add(15 * time.Minute)
		}
		_ = s.db.UpdateLoginState(ctx, user.ID, failed, locked)
		_ = s.db.CreateAuditLog(ctx, mustUUID(user.ID), "auth.login_failed", "user", user.ID, ip, userAgent,
			map[string]any{"reason": "invalid_password"})
		if failed >= 5 {
			s.publishSecurityEvent(mustUUID(user.ID), "Cuenta bloqueada por intentos fallidos",
				"Se detectaron 5 intentos fallidos de inicio de sesión.", "high")
		}
		return nil, models.ErrInvalidCredentials
	}
	_ = s.db.UpdateLoginState(ctx, user.ID, 0, time.Time{})

	if user.MFAEnabled {
		if req.Code == "" {
			challenge, err := s.jwt.IssueMFAChallenge(user.ID, user.Email)
			if err != nil {
				return nil, err
			}
			claims, err := s.jwt.ParseMFAChallenge(challenge)
			if err != nil {
				return nil, err
			}
			if err := s.store.StoreMFAChallenge(ctx, user.ID, claims.ID, 5*time.Minute); err != nil {
				return nil, err
			}
			return &session{Response: &models.TokenResponse{
				MFARequired: true,
				Challenge:   challenge,
				TokenType:   "mfa-challenge",
			}}, nil
		}
		if err := s.verifyCode(ctx, user.ID, req.Code); err != nil {
			return nil, err
		}
	}

	return s.newFamilySession(ctx, user, ip, userAgent)
}

func (s *AuthService) VerifyMFAChallenge(ctx context.Context, req models.MFAChallengeRequest, ip, userAgent string) (*session, error) {
	if err := s.validate.Struct(req); err != nil {
		return nil, err
	}
	claims, err := s.jwt.ParseMFAChallenge(req.Challenge)
	if err != nil {
		return nil, models.ErrUnauthorized
	}
	userID, err := s.store.ConsumeMFAChallenge(ctx, claims.ID)
	if err != nil {
		return nil, models.ErrUnauthorized
	}
	if userID != claims.Subject {
		return nil, models.ErrUnauthorized
	}
	user, err := s.db.GetUserByID(ctx, userID)
	if err != nil || !user.IsActive {
		return nil, models.ErrUnauthorized
	}
	if err := s.verifyCode(ctx, user.ID, req.Code); err != nil {
		return nil, err
	}
	return s.newFamilySession(ctx, user, ip, userAgent)
}

func (s *AuthService) Refresh(ctx context.Context, refreshToken, ip, userAgent string) (*session, error) {
	rotated, family, userID, err := s.store.RotateRefresh(ctx, refreshToken, s.cfg.RefreshTTL)
	if err != nil {
		if err == models.ErrTokenReuse {
			_ = s.db.CreateAuditLog(ctx, nil, "auth.refresh_reuse", "session", family, ip, userAgent,
				map[string]any{"severity": "critical"})
			s.publishSecurityEvent(mustUUID(userID), "Reuso de refresh token detectado",
				"Se revocó la familia de tokens por posible robo de sesión.", "critical")
		}
		return nil, err
	}
	user, err := s.db.GetUserByID(ctx, userID)
	if err != nil || !user.IsActive {
		return nil, models.ErrUnauthorized
	}
	return s.buildSession(ctx, user, family, rotated, ip, userAgent)
}

func (s *AuthService) Logout(ctx context.Context, refreshToken, jti, userID, ip, userAgent string) error {
	family, err := s.store.FamilyForToken(ctx, refreshToken)
	if err == nil {
		if err := s.store.RevokeFamily(ctx, family); err != nil {
			return err
		}
	}
	if err := s.store.BlacklistJTI(ctx, jti, s.cfg.AccessTTL); err != nil {
		return err
	}
	actor := any(nil)
	if userID != "" {
		actor = mustUUID(userID)
	}
	return s.db.CreateAuditLog(ctx, actor, "auth.logout", "session", family, ip, userAgent, map[string]any{})
}

func (s *AuthService) Register(ctx context.Context, req models.RegisterRequest, actorID, ip, userAgent string) (*models.User, error) {
	if err := s.validate.Struct(req); err != nil {
		return nil, err
	}
	hash, err := crypto.HashPassword(req.Password, s.cfg.PasswordPepper)
	if err != nil {
		return nil, err
	}
	user, err := s.db.CreateUser(ctx, req.Email, hash, req.FullName, string(req.Role))
	if err != nil {
		return nil, err
	}
	_ = s.db.CreateAuditLog(ctx, mustUUID(actorID), "user.created", "user", user.ID, ip, userAgent,
		map[string]any{"role": req.Role})
	return user, nil
}

func (s *AuthService) SetupMFA(ctx context.Context, userID string) (*models.MFASetupResponse, error) {
	user, err := s.db.GetUserByID(ctx, userID)
	if err != nil {
		return nil, err
	}
	_, secret, qr, err := crypto.GenerateTOTP("CyberPulse", user.Email)
	if err != nil {
		return nil, err
	}
	encrypted, err := s.aes.Encrypt(secret)
	if err != nil {
		return nil, err
	}
	if err := s.db.SetMFASecret(ctx, user.ID, encrypted); err != nil {
		return nil, err
	}
	uri := crypto.GenerateProvisioningURI("CyberPulse", user.Email, secret)
	return &models.MFASetupResponse{
		Secret: secret, URI: uri, QRCode: qr,
		Instructions: "Escanea el QR con Google Authenticator o Authy y confirma con un código de 6 dígitos.",
	}, nil
}

func (s *AuthService) EnableMFA(ctx context.Context, userID, code string) error {
	encrypted, err := s.db.GetMFASecret(ctx, userID)
	if err != nil {
		return err
	}
	secret, err := s.aes.Decrypt(encrypted)
	if err != nil {
		return err
	}
	if !crypto.ValidateTOTP(secret, code, time.Now()) {
		return models.ErrInvalidCredentials
	}
	if err := s.store.ConsumeTOTPCode(ctx, userID, code); err != nil {
		return err
	}
	return s.db.SetMFAEnabled(ctx, userID, true, nil)
}

func (s *AuthService) DisableMFA(ctx context.Context, userID, code, password, ip, userAgent string) error {
	user, hash, err := s.db.GetUserByEmailFromID(ctx, userID)
	if err != nil {
		return err
	}
	if !crypto.VerifyPassword(password, s.cfg.PasswordPepper, hash) {
		return models.ErrInvalidCredentials
	}
	encrypted, err := s.db.GetMFASecret(ctx, userID)
	if err != nil {
		return err
	}
	secret, err := s.aes.Decrypt(encrypted)
	if err != nil {
		return err
	}
	if !crypto.ValidateTOTP(secret, code, time.Now()) {
		return models.ErrInvalidCredentials
	}
	if err := s.store.ConsumeTOTPCode(ctx, userID, code); err != nil {
		return err
	}
	empty := ""
	if err := s.db.SetMFAEnabled(ctx, userID, false, &empty); err != nil {
		return err
	}
	return s.db.CreateAuditLog(ctx, mustUUID(user.ID), "mfa.disabled", "user", user.ID, ip, userAgent, map[string]any{})
}

func (s *AuthService) verifyCode(ctx context.Context, userID, code string) error {
	encrypted, err := s.db.GetMFASecret(ctx, userID)
	if err != nil {
		return models.ErrUnauthorized
	}
	secret, err := s.aes.Decrypt(encrypted)
	if err != nil {
		return models.ErrUnauthorized
	}
	if !crypto.ValidateTOTP(secret, code, time.Now()) {
		return models.ErrInvalidCredentials
	}
	return s.store.ConsumeTOTPCode(ctx, userID, code)
}

func (s *AuthService) newFamilySession(ctx context.Context, user *models.User, ip, userAgent string) (*session, error) {
	refresh, family, err := s.store.IssueRefresh(ctx, user.ID, s.cfg.RefreshTTL)
	if err != nil {
		return nil, err
	}
	return s.buildSession(ctx, user, family, refresh, ip, userAgent)
}

func (s *AuthService) buildSession(ctx context.Context, user *models.User, family, refresh, ip, userAgent string) (*session, error) {
	access, err := s.jwt.IssueAccess(user.ID, user.Email, string(user.Role), family)
	if err != nil {
		return nil, err
	}
	if err := s.store.BindAccessJTI(ctx, family, access.JTI, s.cfg.RefreshTTL); err != nil {
		return nil, err
	}
	_ = s.db.CreateAuditLog(ctx, mustUUID(user.ID), "auth.session_issued", "user", user.ID, ip, userAgent,
		map[string]any{"family": family, "refresh_source": "httpOnly_cookie"})
	return &session{
		Response: &models.TokenResponse{
			AccessToken: access.Token,
			TokenType:   "Bearer",
			ExpiresIn:   int(s.cfg.AccessTTL.Seconds()),
		},
		RefreshToken: refresh,
		FamilyID:     family,
	}, nil
}

func (s *AuthService) publishSecurityEvent(userID uuid.UUID, title, message, severity string) {
	s.hub.Publish(RealtimeEvent{
		Type: "security_alert", Title: title, Message: message,
		Severity: severity, UserID: userID,
	})
}

func mustUUID(value string) uuid.UUID {
	id, err := uuid.Parse(value)
	if err != nil {
		return uuid.Nil
	}
	return id
}
