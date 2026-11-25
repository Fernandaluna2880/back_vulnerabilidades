CREATE OR REPLACE VIEW v_asset_risk AS
SELECT
    a.id AS asset_id,
    a.owner_id,
    a.label,
    a.type,
    a.criticality,
    COUNT(DISTINCT f.id) AS finding_count,
    COALESCE(MAX(f.score), 0) AS max_score,
    COUNT(DISTINCT i.id) AS incident_count
FROM assets a
LEFT JOIN scans s ON s.owner_id = a.owner_id AND s.target = a.value
LEFT JOIN findings f ON f.scan_id = s.id AND f.status = 'open'
LEFT JOIN incidents i ON i.asset_id = a.id AND i.status NOT IN ('resolved', 'closed')
GROUP BY a.id, a.owner_id, a.label, a.type, a.criticality;

CREATE OR REPLACE VIEW v_security_posture AS
SELECT
    owner_id,
    COUNT(DISTINCT id) AS total_scans,
    COALESCE(AVG(risk_score), 0) AS average_risk
FROM scans
WHERE status = 'completed'
GROUP BY owner_id;
