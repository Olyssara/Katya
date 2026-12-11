package controller

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"time"

	"github.com/ClayzaAubert/Katya/internal/policy"
	"github.com/ClayzaAubert/Katya/internal/proto"
)

// IncidentCooldown is how long reports of one fingerprint merge.
const IncidentCooldown = 10 * time.Minute

var nodeFingerprintRE = regexp.MustCompile(`^[0-9a-f]{64}$`)

// recordIncident stores a node failure report. It returns the incident ID, or
// "" when the node or unit is unknown or unmonitored. Messages are untrusted
// data: the fingerprint is validated and the payload is redacted before storage.
func recordIncident(ctx context.Context, db *sql.DB, nodeFingerprint string, msg proto.Message, cooldown time.Duration) (string, error) {
	var payload proto.Incident
	if err := msg.DecodeBody(&payload); err != nil {
		return "", fmt.Errorf("controller: decode incident: %w", err)
	}
	if !nodeFingerprintRE.MatchString(payload.Fingerprint) {
		return "", fmt.Errorf("controller: invalid incident fingerprint")
	}
	if payload.Unit == "" || payload.Kind == "" {
		return "", fmt.Errorf("controller: incident unit and kind are required")
	}
	if cooldown <= 0 {
		cooldown = IncidentCooldown
	}

	var serverID int64
	err := db.QueryRowContext(ctx,
		`SELECT s.id FROM servers s
		 JOIN identities i ON i.id = s.node_identity_id
		 WHERE i.fingerprint = ?`, nodeFingerprint,
	).Scan(&serverID)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil // unknown node: ignore
	}
	if err != nil {
		return "", fmt.Errorf("controller: resolve node: %w", err)
	}

	var serviceID int64
	err = db.QueryRowContext(ctx,
		`SELECT id FROM services WHERE server_id = ? AND unit = ? AND monitored = 1`,
		serverID, payload.Unit,
	).Scan(&serviceID)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil // unmonitored unit: ignore
	}
	if err != nil {
		return "", fmt.Errorf("controller: resolve service: %w", err)
	}

	ts := msg.TS
	if payload.FirstSeen > 0 && payload.FirstSeen < ts {
		ts = payload.FirstSeen
	}
	severity := payload.Severity
	if severity == "" {
		severity = "unknown"
	}

	var existingID string
	var lastSeen int64
	err = db.QueryRowContext(ctx,
		`SELECT id, last_seen FROM incidents
		 WHERE fingerprint = ? AND resolved_at IS NULL
		 ORDER BY last_seen DESC LIMIT 1`, payload.Fingerprint,
	).Scan(&existingID, &lastSeen)
	if err == nil && msg.TS-lastSeen <= int64(cooldown/time.Second) {
		if _, err := db.ExecContext(ctx,
			`UPDATE incidents SET count = count + 1, last_seen = ?, summary = ? WHERE id = ?`,
			msg.TS, payload.Summary, existingID,
		); err != nil {
			return "", fmt.Errorf("controller: merge incident: %w", err)
		}
		return existingID, nil
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return "", fmt.Errorf("controller: look up incident: %w", err)
	}

	random := make([]byte, 16)
	if _, err := rand.Read(random); err != nil {
		return "", fmt.Errorf("controller: incident id: %w", err)
	}
	incidentID := hex.EncodeToString(random)
	count := payload.Count
	if count <= 0 {
		count = 1
	}
	if _, err := db.ExecContext(ctx,
		`INSERT INTO incidents(id, service_id, fingerprint, severity, state, first_seen, last_seen, count, summary)
		 VALUES (?, ?, ?, ?, 'DETECTED', ?, ?, ?, ?)`,
		incidentID, serviceID, payload.Fingerprint, severity, ts, msg.TS, count, payload.Summary,
	); err != nil {
		return "", fmt.Errorf("controller: insert incident: %w", err)
	}
	if _, err := db.ExecContext(ctx,
		`INSERT INTO events(incident_id, ts, source, payload_json) VALUES (?, ?, 'node', ?)`,
		incidentID, msg.TS, policy.Redact(string(msg.Body)),
	); err != nil {
		return "", fmt.Errorf("controller: insert event: %w", err)
	}
	return incidentID, nil
}
