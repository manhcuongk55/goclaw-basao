package pg

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/nextlevelbuilder/goclaw/internal/basao"
	"github.com/nextlevelbuilder/goclaw/internal/store"
)

// PGBasaoStore implements basao.BasaoStore backed by PostgreSQL.
type PGBasaoStore struct {
	db *sql.DB
}

// NewPGBasaoStore creates a new PostgreSQL-backed BasaoStore.
func NewPGBasaoStore(db *sql.DB) *PGBasaoStore {
	return &PGBasaoStore{db: db}
}

// --- Capabilities ---

func (s *PGBasaoStore) RegisterCapability(ctx context.Context, cap *basao.CapabilityData) error {
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO basao_capabilities (id, service_id, name, description, version, status, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		ON CONFLICT (service_id, name) DO UPDATE SET
			description = EXCLUDED.description,
			version = EXCLUDED.version,
			status = EXCLUDED.status,
			updated_at = EXCLUDED.updated_at
	`, cap.ID, cap.ServiceID, cap.Name, cap.Description, cap.Version, cap.Status, cap.CreatedAt, cap.UpdatedAt)
	return err
}

func (s *PGBasaoStore) HasCapability(ctx context.Context, serviceID, capability string) (bool, error) {
	var exists bool
	err := s.db.QueryRowContext(ctx, `
		SELECT EXISTS(SELECT 1 FROM basao_capabilities WHERE service_id = $1 AND name = $2 AND status = 'active')
	`, serviceID, capability).Scan(&exists)
	return exists, err
}

func (s *PGBasaoStore) ListCapabilities(ctx context.Context, serviceID string) ([]basao.CapabilityData, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, service_id, name, description, version, status, created_at, updated_at
		FROM basao_capabilities WHERE service_id = $1 ORDER BY name
	`, serviceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var caps []basao.CapabilityData
	for rows.Next() {
		var c basao.CapabilityData
		if err := rows.Scan(&c.ID, &c.ServiceID, &c.Name, &c.Description, &c.Version, &c.Status, &c.CreatedAt, &c.UpdatedAt); err != nil {
			return nil, err
		}
		caps = append(caps, c)
	}
	return caps, rows.Err()
}

// --- Grants ---

func (s *PGBasaoStore) GrantCapability(ctx context.Context, grant *basao.GrantData) error {
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO basao_grants (id, grantor_id, grantee_id, capability, constraints, expires_at, status, granted_by, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
		ON CONFLICT (grantor_id, grantee_id, capability) DO UPDATE SET
			constraints = EXCLUDED.constraints,
			expires_at = EXCLUDED.expires_at,
			status = EXCLUDED.status,
			granted_by = EXCLUDED.granted_by,
			updated_at = EXCLUDED.updated_at
	`, grant.ID, grant.GrantorID, grant.GranteeID, grant.Capability, grant.Constraints,
		grant.ExpiresAt, grant.Status, grant.GrantedBy, grant.CreatedAt, grant.UpdatedAt)
	return err
}

func (s *PGBasaoStore) RevokeGrant(ctx context.Context, grantID uuid.UUID) error {
	_, err := s.db.ExecContext(ctx, `
		UPDATE basao_grants SET status = 'revoked', updated_at = $2 WHERE id = $1
	`, grantID, time.Now().UTC())
	return err
}

func (s *PGBasaoStore) GetActiveGrant(ctx context.Context, granteeID, capability string) (*basao.GrantData, error) {
	var g basao.GrantData
	err := s.db.QueryRowContext(ctx, `
		SELECT id, grantor_id, grantee_id, capability, constraints, expires_at, status, granted_by, created_at, updated_at
		FROM basao_grants
		WHERE grantee_id = $1 AND capability = $2 AND status = 'active'
		LIMIT 1
	`, granteeID, capability).Scan(
		&g.ID, &g.GrantorID, &g.GranteeID, &g.Capability, &g.Constraints,
		&g.ExpiresAt, &g.Status, &g.GrantedBy, &g.CreatedAt, &g.UpdatedAt,
	)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &g, nil
}

func (s *PGBasaoStore) ListGrants(ctx context.Context, serviceID string) ([]basao.GrantData, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, grantor_id, grantee_id, capability, constraints, expires_at, status, granted_by, created_at, updated_at
		FROM basao_grants WHERE grantor_id = $1 OR grantee_id = $1
		ORDER BY created_at DESC
	`, serviceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var grants []basao.GrantData
	for rows.Next() {
		var g basao.GrantData
		if err := rows.Scan(&g.ID, &g.GrantorID, &g.GranteeID, &g.Capability, &g.Constraints,
			&g.ExpiresAt, &g.Status, &g.GrantedBy, &g.CreatedAt, &g.UpdatedAt); err != nil {
			return nil, err
		}
		grants = append(grants, g)
	}
	return grants, rows.Err()
}

// --- Public Keys ---

func (s *PGBasaoStore) StorePublicKey(ctx context.Context, key *basao.PublicKeyData) error {
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO basao_keys (id, service_id, algorithm, public_key, expires_at, status, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		ON CONFLICT (service_id, algorithm) DO UPDATE SET
			public_key = EXCLUDED.public_key,
			expires_at = EXCLUDED.expires_at,
			status = EXCLUDED.status,
			updated_at = EXCLUDED.updated_at
	`, key.ID, key.ServiceID, key.Algorithm, key.PublicKey, key.ExpiresAt, key.Status, key.CreatedAt, key.UpdatedAt)
	return err
}

func (s *PGBasaoStore) GetPublicKey(ctx context.Context, serviceID, algorithm string) (*basao.PublicKeyData, error) {
	var k basao.PublicKeyData
	err := s.db.QueryRowContext(ctx, `
		SELECT id, service_id, algorithm, public_key, expires_at, status, created_at, updated_at
		FROM basao_keys WHERE service_id = $1 AND algorithm = $2 AND status = 'active'
	`, serviceID, algorithm).Scan(
		&k.ID, &k.ServiceID, &k.Algorithm, &k.PublicKey, &k.ExpiresAt, &k.Status, &k.CreatedAt, &k.UpdatedAt,
	)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &k, nil
}

func (s *PGBasaoStore) ListPublicKeys(ctx context.Context, serviceID string) ([]basao.PublicKeyData, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, service_id, algorithm, public_key, expires_at, status, created_at, updated_at
		FROM basao_keys WHERE service_id = $1 ORDER BY algorithm
	`, serviceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var keys []basao.PublicKeyData
	for rows.Next() {
		var k basao.PublicKeyData
		if err := rows.Scan(&k.ID, &k.ServiceID, &k.Algorithm, &k.PublicKey, &k.ExpiresAt, &k.Status, &k.CreatedAt, &k.UpdatedAt); err != nil {
			return nil, err
		}
		keys = append(keys, k)
	}
	return keys, rows.Err()
}

func (s *PGBasaoStore) RevokePublicKey(ctx context.Context, keyID uuid.UUID) error {
	_, err := s.db.ExecContext(ctx, `
		UPDATE basao_keys SET status = 'revoked', updated_at = $2 WHERE id = $1
	`, keyID, time.Now().UTC())
	return err
}

// --- Envelope Log ---

func (s *PGBasaoStore) LogEnvelope(ctx context.Context, entry *basao.EnvelopeLogEntry) error {
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO basao_envelope_log (id, envelope_id, source_service, target_service, domain, action, status, error_message, duration_ms, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
	`, entry.ID, entry.EnvelopeID, entry.SourceService, entry.TargetService,
		entry.Domain, entry.Action, entry.Status, entry.ErrorMessage, entry.DurationMs,
		entry.CreatedAt, entry.UpdatedAt)
	return err
}

func (s *PGBasaoStore) ListEnvelopeLogs(ctx context.Context, opts basao.EnvelopeLogFilter) ([]basao.EnvelopeLogEntry, error) {
	query := `SELECT id, envelope_id, source_service, target_service, domain, action, status, error_message, duration_ms, created_at, updated_at
		FROM basao_envelope_log WHERE 1=1`
	args := []any{}
	argN := 1

	if opts.SourceService != "" {
		query += fmt.Sprintf(" AND source_service = $%d", argN)
		args = append(args, opts.SourceService)
		argN++
	}
	if opts.TargetService != "" {
		query += fmt.Sprintf(" AND target_service = $%d", argN)
		args = append(args, opts.TargetService)
		argN++
	}
	if opts.Domain != "" {
		query += fmt.Sprintf(" AND domain = $%d", argN)
		args = append(args, opts.Domain)
		argN++
	}
	if opts.Status != "" {
		query += fmt.Sprintf(" AND status = $%d", argN)
		args = append(args, opts.Status)
		argN++
	}

	query += " ORDER BY created_at DESC"

	limit := opts.Limit
	if limit <= 0 {
		limit = 50
	}
	query += fmt.Sprintf(" LIMIT $%d", argN)
	args = append(args, limit)
	argN++

	if opts.Offset > 0 {
		query += fmt.Sprintf(" OFFSET $%d", argN)
		args = append(args, opts.Offset)
	}

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var entries []basao.EnvelopeLogEntry
	for rows.Next() {
		var e basao.EnvelopeLogEntry
		if err := rows.Scan(&e.ID, &e.EnvelopeID, &e.SourceService, &e.TargetService,
			&e.Domain, &e.Action, &e.Status, &e.ErrorMessage, &e.DurationMs,
			&e.CreatedAt, &e.UpdatedAt); err != nil {
			return nil, err
		}
		entries = append(entries, e)
	}
	return entries, rows.Err()
}

func (s *PGBasaoStore) GetEnvelopeLog(ctx context.Context, envelopeID uuid.UUID) (*basao.EnvelopeLogEntry, error) {
	var e basao.EnvelopeLogEntry
	err := s.db.QueryRowContext(ctx, `
		SELECT id, envelope_id, source_service, target_service, domain, action, status, error_message, duration_ms, created_at, updated_at
		FROM basao_envelope_log WHERE envelope_id = $1
	`, envelopeID).Scan(&e.ID, &e.EnvelopeID, &e.SourceService, &e.TargetService,
		&e.Domain, &e.Action, &e.Status, &e.ErrorMessage, &e.DurationMs,
		&e.CreatedAt, &e.UpdatedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &e, nil
}

// Compile-time check that PGBasaoStore implements basao.BasaoStore.
var _ basao.BasaoStore = (*PGBasaoStore)(nil)
