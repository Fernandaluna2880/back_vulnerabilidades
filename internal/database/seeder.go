package database

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/google/uuid"

	"cyberpulse/backend/internal/crypto"
)

func (db *DB) Seed(ctx context.Context, aes *crypto.AESGCM, pepper string) error {
	var count int
	if err := db.Pool.QueryRow(ctx, "SELECT COUNT(*) FROM users").Scan(&count); err != nil {
		return err
	}
	if count > 0 {
		return nil
	}

	accounts := []struct {
		email, password, name, role string
	}{
		{"admin@cyberpulse.local", "Admin!2026Secure", "María Fernanda Sánchez", string("admin")},
		{"analyst@cyberpulse.local", "Analyst!2026Secure", "Ana Sofía Ramírez", string("analyst")},
		{"viewer@cyberpulse.local", "Viewer!2026Secure", "Carlos Alberto López", string("viewer")},
	}

	ids := make(map[string]uuid.UUID, len(accounts))
	for _, account := range accounts {
		hash, err := crypto.HashPassword(account.password, pepper)
		if err != nil {
			return err
		}
		id := uuid.New()
		if _, err := db.Pool.Exec(ctx, `
			INSERT INTO users (id, email, password_hash, full_name, role, is_active, mfa_enabled)
			VALUES ($1, $2, $3, $4, $5, TRUE, FALSE)
			ON CONFLICT DO NOTHING
		`, id, account.email, hash, account.name, account.role); err != nil {
			return fmt.Errorf("sembrando usuario %s: %w", account.email, err)
		}
		ids[account.role] = id
	}

	adminID := ids["admin"]
	analystID := ids["analyst"]
	viewerID := ids["viewer"]

	credential, err := aes.Encrypt("LegacyBackup!2024")
	if err != nil {
		return err
	}

	assets := []struct {
		id                 uuid.UUID
		owner              uuid.UUID
		kind, value, label string
		encrypted          *string
		criticality        int
		tags               []string
	}{
		{uuid.New(), adminID, "domain", "produccion.cyberpulse.local", "Dominio de producción", nil, 5, []string{"production", "internet"}},
		{uuid.New(), adminID, "ip", "203.0.113.42", "Servidor perimetral", nil, 5, []string{"dmz", "firewall"}},
		{uuid.New(), adminID, "email", "soc@cyberpulse.local", "Buzón del SOC", nil, 3, []string{"identity"}},
		{uuid.New(), adminID, "credential", "backup@legacy.example.com", "Credencial legacy", &credential, 5, []string{"legacy", "rotation-pending"}},
		{uuid.New(), analystID, "domain", "analitica.example.org", "Portal analítica", nil, 3, []string{"staging"}},
		{uuid.New(), viewerID, "url", "https://status.example.org", "Panel de estado", nil, 2, []string{"public"}},
	}

	for _, asset := range assets {
		if _, err := db.Pool.Exec(ctx, `
			INSERT INTO assets (id, owner_id, type, value, value_enc, label, criticality, status, tags)
			VALUES ($1, $2, $3, $4, $5, $6, $7, 'monitoring', $8)
			ON CONFLICT DO NOTHING
		`, asset.id, asset.owner, asset.kind, asset.value, asset.encrypted, asset.label, asset.criticality, asset.tags); err != nil {
			return fmt.Errorf("sembrando activo: %w", err)
		}
	}

	now := time.Now().UTC()
	scanSpecs := []struct {
		owner            uuid.UUID
		provider, target string
		score            float64
		ago              time.Duration
	}{
		{adminID, "shodan", "203.0.113.42", 86.5, 2 * time.Hour},
		{adminID, "leakcheck", "soc@cyberpulse.local", 72.0, 26 * time.Hour},
		{adminID, "virustotal", "produccion.cyberpulse.local", 34.5, 4 * 24 * time.Hour},
		{analystID, "virustotal", "analitica.example.org", 18.0, 3 * time.Hour},
		{viewerID, "leakcheck", "viewer@cyberpulse.local", 12.0, 5 * time.Hour},
	}

	scanIDs := make([]uuid.UUID, len(scanSpecs))
	for i, spec := range scanSpecs {
		scanIDs[i] = uuid.New()
		started := now.Add(-spec.ago)
		raw, _ := json.Marshal(map[string]any{"source": "seed", "score": spec.score, "provider": spec.provider})
		if _, err := db.Pool.Exec(ctx, `
			INSERT INTO scans (id, owner_id, provider, target, status, risk_score, source, started_at, finished_at, raw, created_at)
			VALUES ($1, $2, $3, $4, 'completed', $5, 'seed', $6, $7, $8, $6)
			ON CONFLICT DO NOTHING
		`, scanIDs[i], spec.owner, spec.provider, spec.target, spec.score, started, started.Add(2*time.Minute), raw); err != nil {
			return fmt.Errorf("sembrando escaneo: %w", err)
		}
	}

	findingSpecs := []struct {
		index                 int
		severity, title, desc string
		score                 float64
		cve                   string
	}{
		{0, "critical", "Puerto RDP expuesto públicamente", "El servicio 3389/tcp está accesible sin restricción de red.", 95, "CVE-2024-21412"},
		{0, "high", "Versión obsoleta de OpenSSL", "El servidor reporta una versión de OpenSSL con vulnerabilidades conocidas.", 82, "CVE-2024-0727"},
		{1, "high", "Credencial corporativa en filtración", "Se encontró la cuenta en una base de datos de credenciales filtradas.", 78, ""},
		{2, "medium", "Reputación de dominio sin verificación DMARC", "El dominio no publica una política DMARC restrictiva.", 45, ""},
		{3, "low", "Banner de servidor informativo", "El servicio revela la versión exacta del framework web.", 28, ""},
	}

	for _, finding := range findingSpecs {
		evidence, _ := json.Marshal(map[string]any{"seed": true, "provider": scanSpecs[finding.index].provider})
		var cve any
		if finding.cve != "" {
			cve = finding.cve
		}
		if _, err := db.Pool.Exec(ctx, `
			INSERT INTO findings (scan_id, owner_id, provider, severity, title, description, cve, score, status, evidence)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'open', $9)
		`, scanIDs[finding.index], scanSpecs[finding.index].owner, scanSpecs[finding.index].provider,
			finding.severity, finding.title, finding.desc, cve, finding.score, evidence); err != nil {
			return fmt.Errorf("sembrando hallazgo: %w", err)
		}
	}

	threatSpecs := []struct {
		owner                       uuid.UUID
		source, indicator, severity string
		title, summary              string
		confidence                  float64
		ago                         time.Duration
	}{
		{adminID, "shodan", "203.0.113.42", "critical", "Nuevos puertos expuestos", "Shodan detectó servicios críticos recién publicados en el activo perimetral.", 94, 35 * time.Minute},
		{adminID, "leakcheck", "soc@cyberpulse.local", "high", "Credencial en brecha conocida", "La cuenta aparece en una filtración con más de 2 millones de registros.", 88, 3 * time.Hour},
		{adminID, "virustotal", "produccion.cyberpulse.local", "medium", "Cambio en reputación", "Un motor de reputación reclasificó el dominio como sospechoso.", 67, 9 * time.Hour},
		{analystID, "virustotal", "analitica.example.org", "low", "Señal de inteligencia", "Se detectó una resolución DNS nueva asociada al dominio.", 45, 6 * time.Hour},
		{viewerID, "leakcheck", "viewer@cyberpulse.local", "info", "Verificación completada", "La cuenta fue verificada sin hallazgos críticos.", 99, 4 * time.Hour},
	}

	for _, threat := range threatSpecs {
		raw, _ := json.Marshal(map[string]any{"seed": true, "source": threat.source})
		if _, err := db.Pool.Exec(ctx, `
			INSERT INTO threat_events (owner_id, source, indicator, severity, title, summary, confidence, source_mode, raw, created_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, 'seed', $8, $9)
		`, threat.owner, threat.source, threat.indicator, threat.severity, threat.title, threat.summary,
			threat.confidence, raw, now.Add(-threat.ago)); err != nil {
			return fmt.Errorf("sembrando evento de amenaza: %w", err)
		}
	}

	incidentSpecs := []struct {
		owner                         uuid.UUID
		title, desc, severity, status string
		ago                           time.Duration
		resolved                      bool
	}{
		{adminID, "Exposición de RDP en servidor perimetral", "Se confirmó exposición pública del puerto 3389 en el activo crítico.", "critical", "investigating", 45 * time.Minute, false},
		{adminID, "Credencial de buzón SOC filtrada", "La cuenta soc@cyberpulse.local apareció en una filtración externa.", "high", "contained", 5 * time.Hour, false},
		{adminID, "Cambio de reputación de dominio", "Se monitoreó una señal de reputación y se cerró tras verificación.", "medium", "resolved", 72 * time.Hour, true},
		{analystID, "Banner informativo en portal analítica", "El servidor revela versión del framework en respuestas HTTP.", "low", "open", 8 * time.Hour, false},
		{viewerID, "Verificación de cuenta sin hallazgos", "Se ejecutó una revisión de rutina sobre la cuenta monitoreada.", "low", "resolved", 50 * time.Hour, true},
	}

	for _, incident := range incidentSpecs {
		id := uuid.New()
		created := now.Add(-incident.ago)
		var resolvedAt any
		if incident.resolved {
			resolvedAt = created.Add(35 * time.Minute)
		}
		if _, err := db.Pool.Exec(ctx, `
			INSERT INTO incidents (id, owner_id, title, description, severity, status, created_by, assigned_to, created_at, updated_at, resolved_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $9, $10)
			ON CONFLICT DO NOTHING
		`, id, incident.owner, incident.title, incident.desc, incident.severity, incident.status,
			incident.owner, adminID, created, resolvedAt); err != nil {
			return fmt.Errorf("sembrando incidente: %w", err)
		}
		if _, err := db.Pool.Exec(ctx, `
			INSERT INTO incident_events (incident_id, owner_id, actor_id, action, note, created_at)
			VALUES ($1, $2, $3, 'comment', $4, $5)
		`, id, incident.owner, incident.owner, "Incidente inicializado con datos de inteligencia de CyberPulse.", created); err != nil {
			return fmt.Errorf("sembrando bitácora: %w", err)
		}
	}

	auditEntries := []struct {
		action, resource, resourceID string
		metadata                     map[string]any
	}{
		{"auth.login", "user", adminID.String(), map[string]any{"method": "password"}},
		{"scan.completed", "scan", scanIDs[0].String(), map[string]any{"provider": "shodan", "risk_score": 86.5}},
		{"mfa.disabled", "user", adminID.String(), map[string]any{"reason": "seed"}},
	}
	for _, entry := range auditEntries {
		metadata, _ := json.Marshal(entry.metadata)
		if _, err := db.Pool.Exec(ctx, `
			INSERT INTO audit_logs (actor_id, action, resource_type, resource_id, ip, user_agent, metadata)
			VALUES ($1, $2, $3, $4, '127.0.0.1', 'CyberPulse seeder', $5)
		`, adminID, entry.action, entry.resource, entry.resourceID, metadata); err != nil {
			return fmt.Errorf("sembrando auditoría: %w", err)
		}
	}

	return nil
}
