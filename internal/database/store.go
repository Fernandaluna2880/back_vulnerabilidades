package database

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"

	"cyberpulse/backend/internal/crypto"
	"cyberpulse/backend/internal/models"
)

func jsonBytes(value map[string]any) []byte {
	if value == nil {
		value = map[string]any{}
	}
	raw, err := json.Marshal(value)
	if err != nil {
		return []byte("{}")
	}
	return raw
}

func decodeJSON(raw []byte) map[string]any {
	if len(raw) == 0 {
		return map[string]any{}
	}
	result := map[string]any{}
	if err := json.Unmarshal(raw, &result); err != nil {
		return map[string]any{}
	}
	return result
}

func nullable(value string) any {
	if strings.TrimSpace(value) == "" {
		return nil
	}
	return value
}

func nullTimeToString(value sql.NullTime) time.Time {
	if value.Valid {
		return value.Time
	}
	return time.Time{}
}

func (db *DB) GetUserByEmail(ctx context.Context, email string) (*models.User, string, error) {
	var id, hash, fullName, role string
	var mfa, active bool
	var failed int
	var locked sql.NullTime
	var created, updated time.Time
	err := db.Pool.QueryRow(ctx, `
		SELECT id, password_hash, full_name, role, mfa_enabled, is_active, failed_logins, locked_until, created_at, updated_at
		FROM users WHERE lower(email) = lower($1)
	`, email).Scan(&id, &hash, &fullName, &role, &mfa, &active, &failed, &locked, &created, &updated)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, "", models.ErrNotFound
	}
	if err != nil {
		return nil, "", err
	}
	return &models.User{
		ID: id, Email: email, FullName: fullName, Role: models.Role(role),
		MFAEnabled: mfa, IsActive: active, FailedLogins: failed,
		LockedUntil: nullTimeToString(locked), CreatedAt: created, UpdatedAt: updated,
	}, hash, nil
}

func (db *DB) GetUserByID(ctx context.Context, id string) (*models.User, error) {
	var userID, email, fullName, role string
	var mfa, active bool
	var failed int
	var locked sql.NullTime
	var created, updated time.Time
	err := db.Pool.QueryRow(ctx, `
		SELECT id, email, full_name, role, mfa_enabled, is_active, failed_logins, locked_until, created_at, updated_at
		FROM users WHERE id = $1
	`, id).Scan(&userID, &email, &fullName, &role, &mfa, &active, &failed, &locked, &created, &updated)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, models.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &models.User{
		ID: userID, Email: email, FullName: fullName, Role: models.Role(role),
		MFAEnabled: mfa, IsActive: active, FailedLogins: failed,
		LockedUntil: nullTimeToString(locked), CreatedAt: created, UpdatedAt: updated,
	}, nil
}

func (db *DB) GetUserByEmailFromID(ctx context.Context, id string) (*models.User, string, error) {
	user, err := db.GetUserByID(ctx, id)
	if err != nil {
		return nil, "", err
	}
	var hash string
	if err := db.Pool.QueryRow(ctx, "SELECT password_hash FROM users WHERE id = $1", id).Scan(&hash); err != nil {
		return nil, "", err
	}
	return user, hash, nil
}

func (db *DB) ListUsers(ctx context.Context) ([]models.User, error) {
	rows, err := db.Pool.Query(ctx, `
		SELECT id, email, full_name, role, mfa_enabled, is_active, failed_logins, locked_until, created_at, updated_at
		FROM users ORDER BY created_at DESC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	users := make([]models.User, 0)
	for rows.Next() {
		var user models.User
		var role string
		var locked sql.NullTime
		if err := rows.Scan(&user.ID, &user.Email, &user.FullName, &role, &user.MFAEnabled, &user.IsActive,
			&user.FailedLogins, &locked, &user.CreatedAt, &user.UpdatedAt); err != nil {
			return nil, err
		}
		user.Role = models.Role(role)
		user.LockedUntil = nullTimeToString(locked)
		users = append(users, user)
	}
	return users, rows.Err()
}

func (db *DB) CreateUser(ctx context.Context, email, hash, fullName, role string) (*models.User, error) {
	id := uuid.NewString()
	_, err := db.Pool.Exec(ctx, `
		INSERT INTO users (id, email, password_hash, full_name, role, is_active, mfa_enabled)
		VALUES ($1, lower($2), $3, $4, $5, TRUE, FALSE)
	`, id, email, hash, fullName, role)
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "duplicate") {
			return nil, models.ErrConflict
		}
		return nil, err
	}
	return db.GetUserByID(ctx, id)
}

func (db *DB) UpdateUserRole(ctx context.Context, id string, role models.Role) error {
	tag, err := db.Pool.Exec(ctx, "UPDATE users SET role = $1, updated_at = now() WHERE id = $2", role, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return models.ErrNotFound
	}
	return nil
}

func (db *DB) UpdateUserActive(ctx context.Context, id string, active bool) error {
	tag, err := db.Pool.Exec(ctx, "UPDATE users SET is_active = $1, updated_at = now() WHERE id = $2", active, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return models.ErrNotFound
	}
	return nil
}

func (db *DB) SetMFASecret(ctx context.Context, id, encryptedSecret string) error {
	tag, err := db.Pool.Exec(ctx, "UPDATE users SET mfa_secret_enc = $1, mfa_enabled = FALSE, updated_at = now() WHERE id = $2", encryptedSecret, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return models.ErrNotFound
	}
	return nil
}

func (db *DB) SetMFAEnabled(ctx context.Context, id string, enabled bool, encryptedSecret *string) error {
	tag, err := db.Pool.Exec(ctx, `UPDATE users SET mfa_enabled = $1, mfa_secret_enc = COALESCE($2, mfa_secret_enc), updated_at = now() WHERE id = $3`, enabled, encryptedSecret, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return models.ErrNotFound
	}
	return nil
}

func (db *DB) UpdateLoginState(ctx context.Context, id string, failed int, lockedUntil time.Time) error {
	var locked any
	if !lockedUntil.IsZero() {
		locked = lockedUntil
	}
	_, err := db.Pool.Exec(ctx, "UPDATE users SET failed_logins = $1, locked_until = $2, updated_at = now() WHERE id = $3", failed, locked, id)
	return err
}

func (db *DB) GetMFASecret(ctx context.Context, id string) (string, error) {
	var secret sql.NullString
	err := db.Pool.QueryRow(ctx, "SELECT mfa_secret_enc FROM users WHERE id = $1", id).Scan(&secret)
	if errors.Is(err, sql.ErrNoRows) {
		return "", models.ErrNotFound
	}
	if err != nil {
		return "", err
	}
	if !secret.Valid || secret.String == "" {
		return "", models.ErrNotFound
	}
	return secret.String, nil
}

func prepareAssetValue(aes *crypto.AESGCM, kind, value string) (string, *string, error) {
	if kind != "credential" {
		return value, nil, nil
	}
	if aes == nil {
		return "", nil, fmt.Errorf("cifrado AES-256-GCM no configurado para credenciales")
	}
	encrypted, err := aes.Encrypt(value)
	if err != nil {
		return "", nil, err
	}
	return models.MaskValue(value), &encrypted, nil
}

func (db *DB) CreateAsset(ctx context.Context, ownerID uuid.UUID, req models.AssetCreateRequest) (*models.Asset, error) {
	storedValue, encrypted, err := prepareAssetValue(db.aes, req.Type, req.Value)
	if err != nil {
		return nil, err
	}
	id := uuid.NewString()
	_, err = db.Pool.Exec(ctx, `
		INSERT INTO assets (id, owner_id, type, value, value_enc, label, criticality, status, tags)
		VALUES ($1, $2, $3, $4, $5, $6, $7, 'active', $8)
	`, id, ownerID, req.Type, storedValue, encrypted, req.Label, req.Criticality, req.Tags)
	if err != nil {
		return nil, err
	}
	return db.GetAsset(ctx, ownerID, false, id)
}

func (db *DB) ListAssets(ctx context.Context, ownerID uuid.UUID, admin bool, limit, offset int) ([]models.Asset, error) {
	query := `SELECT id, owner_id, type, value, COALESCE(value_enc, ''), label, criticality, status, tags, created_at, updated_at FROM assets WHERE 1=1`
	args := []any{}
	if !admin {
		args = append(args, ownerID)
		query += fmt.Sprintf(" AND owner_id = $%d", len(args))
	}
	args = append(args, limit, offset)
	query += fmt.Sprintf(" ORDER BY created_at DESC LIMIT $%d OFFSET $%d", len(args)-1, len(args))
	rows, err := db.Pool.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	assets := make([]models.Asset, 0)
	for rows.Next() {
		asset, err := scanAsset(rows)
		if err != nil {
			return nil, err
		}
		assets = append(assets, *asset)
	}
	return assets, rows.Err()
}

func (db *DB) GetAsset(ctx context.Context, ownerID uuid.UUID, admin bool, id string) (*models.Asset, error) {
	query := `SELECT id, owner_id, type, value, COALESCE(value_enc, ''), label, criticality, status, tags, created_at, updated_at FROM assets WHERE id = $1`
	args := []any{id}
	if !admin {
		args = append(args, ownerID)
		query += " AND owner_id = $2"
	}
	asset, err := scanAsset(db.Pool.QueryRow(ctx, query, args...))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, models.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return asset, nil
}

func scanAsset(row interface{ Scan(dest ...any) error }) (*models.Asset, error) {
	var asset models.Asset
	var tags []string
	if err := row.Scan(&asset.ID, &asset.OwnerID, &asset.Type, &asset.Value, &asset.EncryptedValue,
		&asset.Label, &asset.Criticality, &asset.Status, &tags, &asset.CreatedAt, &asset.UpdatedAt); err != nil {
		return nil, err
	}
	asset.Tags = tags
	asset.MaskedValue = models.MaskValue(asset.Value)
	if asset.Type == "credential" {
		asset.Value = asset.MaskedValue
	}
	return &asset, nil
}

func (db *DB) UpdateAsset(ctx context.Context, ownerID uuid.UUID, admin bool, id string, req models.AssetUpdateRequest) (*models.Asset, error) {
	asset, err := db.GetAsset(ctx, ownerID, admin, id)
	if err != nil {
		return nil, err
	}
	if req.Label != nil {
		asset.Label = *req.Label
	}
	if req.Criticality != nil {
		asset.Criticality = *req.Criticality
	}
	if req.Status != nil {
		asset.Status = *req.Status
	}
	if req.Tags != nil {
		asset.Tags = *req.Tags
	}
	_, err = db.Pool.Exec(ctx, `
		UPDATE assets SET label = $1, criticality = $2, status = $3, tags = $4, updated_at = now()
		WHERE id = $5 AND owner_id = $6
	`, asset.Label, asset.Criticality, asset.Status, asset.Tags, id, asset.OwnerID)
	if err != nil {
		return nil, err
	}
	return db.GetAsset(ctx, ownerID, admin, id)
}

func (db *DB) DeleteAsset(ctx context.Context, ownerID uuid.UUID, admin bool, id string) error {
	query := "DELETE FROM assets WHERE id = $1"
	args := []any{id}
	if !admin {
		args = append(args, ownerID)
		query += " AND owner_id = $2"
	}
	tag, err := db.Pool.Exec(ctx, query, args...)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return models.ErrNotFound
	}
	return nil
}

func (db *DB) CreateScan(ctx context.Context, ownerID uuid.UUID, provider, target, source string) (uuid.UUID, error) {
	id := uuid.New()
	return id, db.CreateScanWithID(ctx, id, ownerID, provider, target, source)
}

func (db *DB) CreateScanWithID(ctx context.Context, id uuid.UUID, ownerID uuid.UUID, provider, target, source string) error {
	_, err := db.Pool.Exec(ctx, `
		INSERT INTO scans (id, owner_id, provider, target, status, source, started_at)
		VALUES ($1, $2, $3, $4, 'queued', $5, now())
		ON CONFLICT (id) DO NOTHING
	`, id, ownerID, provider, target, source)
	return err
}

func (db *DB) UpdateScan(ctx context.Context, id uuid.UUID, status, source string, score float64, raw map[string]any, finished bool) error {
	var finishedAt any
	if finished {
		finishedAt = time.Now().UTC()
	}
	_, err := db.Pool.Exec(ctx, `
		UPDATE scans SET status = $1, source = $2, risk_score = $3, raw = $4, finished_at = COALESCE($5, finished_at)
		WHERE id = $6
	`, status, source, score, jsonBytes(raw), finishedAt, id)
	return err
}

func scanScan(row interface{ Scan(dest ...any) error }) (*models.Scan, error) {
	var scan models.Scan
	var raw []byte
	var started sql.NullTime
	var finished sql.NullTime
	if err := row.Scan(&scan.ID, &scan.OwnerID, &scan.Provider, &scan.Target, &scan.Status,
		&scan.RiskScore, &scan.Source, &started, &finished, &raw, &scan.CreatedAt); err != nil {
		return nil, err
	}
	if started.Valid {
		scan.StartedAt = started.Time
	}
	if finished.Valid {
		scan.FinishedAt = finished.Time
	}
	scan.Raw = decodeJSON(raw)
	return &scan, nil
}

func (db *DB) ListScans(ctx context.Context, ownerID uuid.UUID, admin bool, limit, offset int) ([]models.Scan, error) {
	query := `SELECT id, owner_id, provider, target, status, risk_score, source, started_at, finished_at, raw, created_at FROM scans WHERE 1=1`
	args := []any{}
	if !admin {
		args = append(args, ownerID)
		query += fmt.Sprintf(" AND owner_id = $%d", len(args))
	}
	args = append(args, limit, offset)
	query += fmt.Sprintf(" ORDER BY created_at DESC LIMIT $%d OFFSET $%d", len(args)-1, len(args))
	rows, err := db.Pool.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	scans := make([]models.Scan, 0)
	for rows.Next() {
		scan, err := scanScan(rows)
		if err != nil {
			return nil, err
		}
		scans = append(scans, *scan)
	}
	return scans, rows.Err()
}

func (db *DB) GetScan(ctx context.Context, ownerID uuid.UUID, admin bool, id string) (*models.Scan, error) {
	query := `SELECT id, owner_id, provider, target, status, risk_score, source, started_at, finished_at, raw, created_at FROM scans WHERE id = $1`
	args := []any{id}
	if !admin {
		args = append(args, ownerID)
		query += " AND owner_id = $2"
	}
	scan, err := scanScan(db.Pool.QueryRow(ctx, query, args...))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, models.ErrNotFound
	}
	return scan, err
}

func (db *DB) CreateFinding(ctx context.Context, scanID, ownerID uuid.UUID, provider, severity, title, description, cve string, score float64, evidence map[string]any) error {
	_, err := db.Pool.Exec(ctx, `
		INSERT INTO findings (scan_id, owner_id, provider, severity, title, description, cve, score, evidence)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
	`, scanID, ownerID, provider, severity, title, description, nullable(cve), score, jsonBytes(evidence))
	return err
}

func scanFinding(row interface{ Scan(dest ...any) error }) (*models.Finding, error) {
	var finding models.Finding
	var cve sql.NullString
	var evidence []byte
	if err := row.Scan(&finding.ID, &finding.ScanID, &finding.OwnerID, &finding.Provider, &finding.Severity,
		&finding.Title, &finding.Description, &cve, &finding.Score, &finding.Status, &evidence, &finding.CreatedAt); err != nil {
		return nil, err
	}
	if cve.Valid {
		finding.CVE = cve.String
	}
	finding.Evidence = decodeJSON(evidence)
	return &finding, nil
}

func (db *DB) ListFindingsByScan(ctx context.Context, ownerID uuid.UUID, admin bool, scanID string) ([]models.Finding, error) {
	query := `SELECT id, scan_id, owner_id, provider, severity, title, description, cve, score, status, evidence, created_at FROM findings WHERE scan_id = $1`
	args := []any{scanID}
	if !admin {
		args = append(args, ownerID)
		query += " AND owner_id = $2"
	}
	query += " ORDER BY score DESC"
	rows, err := db.Pool.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	findings := make([]models.Finding, 0)
	for rows.Next() {
		finding, err := scanFinding(rows)
		if err != nil {
			return nil, err
		}
		findings = append(findings, *finding)
	}
	return findings, rows.Err()
}

func (db *DB) CreateThreatEvent(ctx context.Context, ownerID uuid.UUID, source, indicator, severity, title, summary string, confidence float64, sourceMode string, raw map[string]any) error {
	_, err := db.Pool.Exec(ctx, `
		INSERT INTO threat_events (owner_id, source, indicator, severity, title, summary, confidence, source_mode, raw)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
	`, ownerID, source, indicator, severity, title, summary, confidence, sourceMode, jsonBytes(raw))
	return err
}

func scanThreat(row interface{ Scan(dest ...any) error }) (*models.ThreatEvent, error) {
	var event models.ThreatEvent
	var raw []byte
	if err := row.Scan(&event.ID, &event.OwnerID, &event.Source, &event.Indicator, &event.Severity,
		&event.Title, &event.Summary, &event.Confidence, &event.SourceMode, &event.IsRead, &raw, &event.CreatedAt); err != nil {
		return nil, err
	}
	event.Raw = decodeJSON(raw)
	return &event, nil
}

func (db *DB) ListThreatEvents(ctx context.Context, ownerID uuid.UUID, admin bool, unreadOnly bool, limit int) ([]models.ThreatEvent, error) {
	query := `SELECT id, owner_id, source, indicator, severity, title, summary, confidence, source_mode, is_read, raw, created_at FROM threat_events WHERE 1=1`
	args := []any{}
	if !admin {
		args = append(args, ownerID)
		query += fmt.Sprintf(" AND owner_id = $%d", len(args))
	}
	if unreadOnly {
		query += " AND is_read = FALSE"
	}
	args = append(args, limit)
	query += fmt.Sprintf(" ORDER BY created_at DESC LIMIT $%d", len(args))
	rows, err := db.Pool.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	events := make([]models.ThreatEvent, 0)
	for rows.Next() {
		event, err := scanThreat(rows)
		if err != nil {
			return nil, err
		}
		events = append(events, *event)
	}
	return events, rows.Err()
}

func (db *DB) MarkThreatRead(ctx context.Context, ownerID uuid.UUID, admin bool, id string) error {
	query := "UPDATE threat_events SET is_read = TRUE WHERE id = $1"
	args := []any{id}
	if !admin {
		args = append(args, ownerID)
		query += " AND owner_id = $2"
	}
	tag, err := db.Pool.Exec(ctx, query, args...)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return models.ErrNotFound
	}
	return nil
}

func scanIncident(row interface{ Scan(dest ...any) error }) (*models.Incident, error) {
	var incident models.Incident
	var assetID, assigned sql.NullString
	var resolved sql.NullTime
	if err := row.Scan(&incident.ID, &incident.OwnerID, &incident.Title, &incident.Description, &incident.Severity,
		&incident.Status, &assetID, &incident.CreatedBy, &assigned, &incident.CreatedAt, &incident.UpdatedAt, &resolved); err != nil {
		return nil, err
	}
	if assetID.Valid {
		incident.AssetID = assetID.String
	}
	if assigned.Valid {
		incident.AssignedTo = assigned.String
	}
	if resolved.Valid {
		incident.ResolvedAt = resolved.Time
	}
	return &incident, nil
}

func (db *DB) CreateIncident(ctx context.Context, ownerID, createdBy uuid.UUID, req models.IncidentCreateRequest) (*models.Incident, error) {
	if req.AssetID != "" {
		if _, err := db.GetAsset(ctx, ownerID, false, req.AssetID); err != nil {
			return nil, err
		}
	}
	id := uuid.NewString()
	_, err := db.Pool.Exec(ctx, `
		INSERT INTO incidents (id, owner_id, title, description, severity, status, asset_id, created_by)
		VALUES ($1, $2, $3, $4, $5, 'open', $6, $7)
	`, id, ownerID, req.Title, req.Description, req.Severity, nullable(req.AssetID), createdBy)
	if err != nil {
		return nil, err
	}
	return db.GetIncident(ctx, ownerID, false, id)
}

func (db *DB) ListIncidents(ctx context.Context, ownerID uuid.UUID, admin bool, limit, offset int) ([]models.Incident, error) {
	query := `SELECT id, owner_id, title, description, severity, status, asset_id, created_by, assigned_to, created_at, updated_at, resolved_at FROM incidents WHERE 1=1`
	args := []any{}
	if !admin {
		args = append(args, ownerID)
		query += fmt.Sprintf(" AND owner_id = $%d", len(args))
	}
	args = append(args, limit, offset)
	query += fmt.Sprintf(" ORDER BY created_at DESC LIMIT $%d OFFSET $%d", len(args)-1, len(args))
	rows, err := db.Pool.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	incidents := make([]models.Incident, 0)
	for rows.Next() {
		incident, err := scanIncident(rows)
		if err != nil {
			return nil, err
		}
		incidents = append(incidents, *incident)
	}
	return incidents, rows.Err()
}

func (db *DB) GetIncident(ctx context.Context, ownerID uuid.UUID, admin bool, id string) (*models.Incident, error) {
	query := `SELECT id, owner_id, title, description, severity, status, asset_id, created_by, assigned_to, created_at, updated_at, resolved_at FROM incidents WHERE id = $1`
	args := []any{id}
	if !admin {
		args = append(args, ownerID)
		query += " AND owner_id = $2"
	}
	incident, err := scanIncident(db.Pool.QueryRow(ctx, query, args...))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, models.ErrNotFound
	}
	return incident, err
}

func (db *DB) UpdateIncident(ctx context.Context, ownerID uuid.UUID, admin bool, id string, req models.IncidentUpdateRequest) (*models.Incident, error) {
	incident, err := db.GetIncident(ctx, ownerID, admin, id)
	if err != nil {
		return nil, err
	}
	if req.Title != nil {
		incident.Title = *req.Title
	}
	if req.Description != nil {
		incident.Description = *req.Description
	}
	if req.Severity != nil {
		incident.Severity = *req.Severity
	}
	if req.Status != nil {
		incident.Status = *req.Status
	}
	if req.AssignedTo != nil {
		incident.AssignedTo = *req.AssignedTo
	}
	var resolved any
	if incident.Status == "resolved" || incident.Status == "closed" {
		if incident.ResolvedAt.IsZero() {
			incident.ResolvedAt = time.Now().UTC()
		}
		resolved = incident.ResolvedAt
	}
	_, err = db.Pool.Exec(ctx, `
		UPDATE incidents SET title = $1, description = $2, severity = $3, status = $4, assigned_to = $5,
		resolved_at = $6, updated_at = now() WHERE id = $7 AND owner_id = $8
	`, incident.Title, incident.Description, incident.Severity, incident.Status, nullable(incident.AssignedTo), resolved, id, incident.OwnerID)
	if err != nil {
		return nil, err
	}
	return db.GetIncident(ctx, ownerID, admin, id)
}

func (db *DB) DeleteIncident(ctx context.Context, ownerID uuid.UUID, admin bool, id string) error {
	query := "DELETE FROM incidents WHERE id = $1"
	args := []any{id}
	if !admin {
		args = append(args, ownerID)
		query += " AND owner_id = $2"
	}
	tag, err := db.Pool.Exec(ctx, query, args...)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return models.ErrNotFound
	}
	return nil
}

func (db *DB) AddIncidentEvent(ctx context.Context, incidentID, ownerID, actorID uuid.UUID, action, note string) error {
	_, err := db.Pool.Exec(ctx, `
		INSERT INTO incident_events (incident_id, owner_id, actor_id, action, note)
		VALUES ($1, $2, $3, $4, $5)
	`, incidentID, ownerID, actorID, action, note)
	return err
}

func (db *DB) ListIncidentEvents(ctx context.Context, ownerID uuid.UUID, admin bool, incidentID string) ([]models.IncidentEvent, error) {
	query := `SELECT id, incident_id, owner_id, actor_id, action, note, created_at FROM incident_events WHERE incident_id = $1`
	args := []any{incidentID}
	if !admin {
		args = append(args, ownerID)
		query += " AND owner_id = $2"
	}
	query += " ORDER BY created_at ASC"
	rows, err := db.Pool.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	events := make([]models.IncidentEvent, 0)
	for rows.Next() {
		var event models.IncidentEvent
		if err := rows.Scan(&event.ID, &event.IncidentID, &event.OwnerID, &event.ActorID, &event.Action, &event.Note, &event.CreatedAt); err != nil {
			return nil, err
		}
		events = append(events, event)
	}
	return events, rows.Err()
}

func (db *DB) CreateAuditLog(ctx context.Context, actorID any, action, resourceType, resourceID, ip, userAgent string, metadata map[string]any) error {
	_, err := db.Pool.Exec(ctx, `
		INSERT INTO audit_logs (actor_id, action, resource_type, resource_id, ip, user_agent, metadata)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
	`, actorID, action, resourceType, nullable(resourceID), nullable(ip), nullable(userAgent), jsonBytes(metadata))
	return err
}

func (db *DB) ListAuditLogs(ctx context.Context, limit, offset int) ([]models.AuditLog, error) {
	rows, err := db.Pool.Query(ctx, `
		SELECT id, COALESCE(actor_id::text, ''), action, resource_type, COALESCE(resource_id, ''),
		COALESCE(ip, ''), COALESCE(user_agent, ''), metadata, created_at
		FROM audit_logs ORDER BY created_at DESC LIMIT $1 OFFSET $2
	`, limit, offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	logs := make([]models.AuditLog, 0)
	for rows.Next() {
		var log models.AuditLog
		var raw []byte
		if err := rows.Scan(&log.ID, &log.ActorID, &log.Action, &log.ResourceType, &log.ResourceID,
			&log.IP, &log.UserAgent, &raw, &log.CreatedAt); err != nil {
			return nil, err
		}
		log.Metadata = decodeJSON(raw)
		logs = append(logs, log)
	}
	return logs, rows.Err()
}

func (db *DB) DashboardMetrics(ctx context.Context, ownerID uuid.UUID, admin bool) (*models.DashboardMetrics, error) {
	metrics := &models.DashboardMetrics{
		Trend:             []models.TrendPoint{},
		SeverityBreakdown: []models.BreakdownPoint{},
		ProviderBreakdown: []models.BreakdownPoint{},
		RecentThreats:     []models.ThreatEvent{},
		RecentIncidents:   []models.Incident{},
	}

	ownerCondition := ""
	args := []any{}
	if !admin {
		ownerCondition = "WHERE owner_id = $1"
		args = append(args, ownerID)
	}

	var avgRisk, avgMTTR, avgMTTD sql.NullFloat64
	metricsQuery := fmt.Sprintf(`
		SELECT
			(SELECT COALESCE(AVG(risk_score), 0) FROM scans %s AND status = 'completed'),
			(SELECT COALESCE(AVG(EXTRACT(EPOCH FROM (resolved_at - created_at)) / 3600), 0) FROM incidents %s AND resolved_at IS NOT NULL),
			(SELECT COALESCE(AVG(EXTRACT(EPOCH FROM (first_seen - created_at)) / 3600), 0)
			 FROM (
				SELECT i.created_at, MIN(ie.created_at) AS first_seen
				FROM incidents i JOIN incident_events ie ON ie.incident_id = i.id
				%s
				GROUP BY i.id, i.created_at
			 ) detection
			)
	`, ownerCondition, ownerCondition, strings.Replace(ownerCondition, "WHERE", "WHERE i.", 1))
	if admin {
		metricsQuery = fmt.Sprintf(`
			SELECT
				(SELECT COALESCE(AVG(risk_score), 0) FROM scans WHERE status = 'completed'),
				(SELECT COALESCE(AVG(EXTRACT(EPOCH FROM (resolved_at - created_at)) / 3600), 0) FROM incidents WHERE resolved_at IS NOT NULL),
				(SELECT COALESCE(AVG(EXTRACT(EPOCH FROM (first_seen - created_at)) / 3600), 0)
				 FROM (
					SELECT i.created_at, MIN(ie.created_at) AS first_seen
					FROM incidents i JOIN incident_events ie ON ie.incident_id = i.id
					GROUP BY i.id, i.created_at
				 ) detection
				)
		`)
		args = []any{}
	}
	if err := db.Pool.QueryRow(ctx, metricsQuery, args...).Scan(&avgRisk, &avgMTTR, &avgMTTD); err != nil {
		return nil, err
	}
	metrics.RiskScore = round(avgRisk.Float64*0.7 + avgMTTR.Float64*0.2 + avgMTTD.Float64*0.1)
	metrics.MTTRHours = round(avgMTTR.Float64)
	metrics.MTTDHours = round(avgMTTD.Float64)

	countArgs := []any{}
	countCondition := ""
	if !admin {
		countArgs = append(countArgs, ownerID)
		countCondition = "WHERE owner_id = $1"
	}
	countQuery := fmt.Sprintf(`
		SELECT
			(SELECT COUNT(*) FROM incidents %s AND status NOT IN ('resolved', 'closed')),
			(SELECT COUNT(*) FROM findings %s AND severity IN ('high', 'critical') AND status = 'open'),
			(SELECT COUNT(*) FROM scans %s AND created_at >= now() - interval '7 days'),
			(SELECT COUNT(*) FROM assets %s)
	`, countCondition, countCondition, countCondition, countCondition)
	if admin {
		countArgs = []any{}
		countQuery = `
			SELECT
				(SELECT COUNT(*) FROM incidents WHERE status NOT IN ('resolved', 'closed')),
				(SELECT COUNT(*) FROM findings WHERE severity IN ('high', 'critical') AND status = 'open'),
				(SELECT COUNT(*) FROM scans WHERE created_at >= now() - interval '7 days'),
				(SELECT COUNT(*) FROM assets)
		`
	}
	if err := db.Pool.QueryRow(ctx, countQuery, countArgs...).Scan(&metrics.OpenIncidents, &metrics.CriticalFindings,
		&metrics.ScansLast7Days, &metrics.MonitoredAssets); err != nil {
		return nil, err
	}

	trendArgs := []any{}
	trendOwner := ""
	if !admin {
		trendArgs = append(trendArgs, ownerID)
		trendOwner = "AND owner_id = $1"
	}
	trendQuery := fmt.Sprintf(`
		WITH days AS (
			SELECT generate_series(CURRENT_DATE - interval '6 days', CURRENT_DATE, interval '1 day')::date AS day
		)
		SELECT d.day::text,
			(SELECT COUNT(*) FROM incidents i WHERE i.created_at::date = d.day %s),
			(SELECT COUNT(*) FROM scans s WHERE s.created_at::date = d.day %s),
			COALESCE((SELECT AVG(s.risk_score) FROM scans s WHERE s.created_at::date = d.day %s), 0)
		FROM days d ORDER BY d.day
	`, trendOwner, trendOwner, trendOwner)
	rows, err := db.Pool.Query(ctx, trendQuery, trendArgs...)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var point models.TrendPoint
		if err := rows.Scan(&point.Date, &point.Incidents, &point.Scans, &point.Risk); err != nil {
			rows.Close()
			return nil, err
		}
		point.Risk = round(point.Risk)
		metrics.Trend = append(metrics.Trend, point)
	}
	rows.Close()

	breakdown, err := db.Pool.Query(ctx, fmt.Sprintf(`
		SELECT severity, COUNT(*)::numeric FROM findings
		%s
		GROUP BY severity ORDER BY severity
	`, func() string {
		if admin {
			return ""
		}
		return "WHERE owner_id = $1"
	}()), func() []any {
		if admin {
			return []any{}
		}
		return []any{ownerID}
	}()...)
	if err == nil {
		for breakdown.Next() {
			var point models.BreakdownPoint
			if err := breakdown.Scan(&point.Name, &point.Value); err == nil {
				metrics.SeverityBreakdown = append(metrics.SeverityBreakdown, point)
			}
		}
		breakdown.Close()
	}

	providers, err := db.Pool.Query(ctx, fmt.Sprintf(`
		SELECT provider, COALESCE(AVG(risk_score), 0) FROM scans
		WHERE status = 'completed' %s
		GROUP BY provider ORDER BY provider
	`, func() string {
		if admin {
			return ""
		}
		return "AND owner_id = $1"
	}()), func() []any {
		if admin {
			return []any{}
		}
		return []any{ownerID}
	}()...)
	if err == nil {
		for providers.Next() {
			var point models.BreakdownPoint
			if err := providers.Scan(&point.Name, &point.Value); err == nil {
				point.Value = round(point.Value)
				metrics.ProviderBreakdown = append(metrics.ProviderBreakdown, point)
			}
		}
		providers.Close()
	}

	metrics.RecentThreats, err = db.ListThreatEvents(ctx, ownerID, admin, false, 6)
	if err != nil {
		return nil, err
	}
	metrics.RecentIncidents, err = db.ListIncidents(ctx, ownerID, admin, 6, 0)
	if err != nil {
		return nil, err
	}
	return metrics, nil
}

func round(value float64) float64 {
	if value == 0 {
		return 0
	}
	return float64(int(value*100+0.5)) / 100
}
