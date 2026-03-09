package basao

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/nextlevelbuilder/goclaw/internal/store"
)

// Capability grant status constants.
const (
	GrantStatusActive  = "active"
	GrantStatusRevoked = "revoked"
	GrantStatusExpired = "expired"
)

// CapabilityData represents a registered capability that a service can perform.
type CapabilityData struct {
	store.BaseModel
	ServiceID   string `json:"service_id"`   // owning service
	Name        string `json:"name"`         // e.g. "finance.transfer.execute"
	Description string `json:"description"`  // human-readable description
	Version     string `json:"version"`      // capability version
	Status      string `json:"status"`       // active / disabled
}

// GrantData represents a capability grant from one service to another.
type GrantData struct {
	store.BaseModel
	GrantorID    string          `json:"grantor_id"`   // service granting the capability
	GranteeID    string          `json:"grantee_id"`   // service receiving the grant
	Capability   string          `json:"capability"`   // capability name
	Constraints  json.RawMessage `json:"constraints"`  // rate limits, amount caps, etc.
	ExpiresAt    *time.Time      `json:"expires_at"`   // nil = never expires
	Status       string          `json:"status"`       // active / revoked / expired
	GrantedBy    string          `json:"granted_by"`   // audit: who created this grant
}

// GrantConstraints defines optional limits on a capability grant.
type GrantConstraints struct {
	MaxPerHour   int   `json:"max_per_hour,omitempty"`
	MaxPerDay    int   `json:"max_per_day,omitempty"`
	MaxAmountVND int64 `json:"max_amount_vnd,omitempty"`
}

// PublicKeyData stores a service's public key for envelope verification.
type PublicKeyData struct {
	store.BaseModel
	ServiceID  string    `json:"service_id"`
	Algorithm  string    `json:"algorithm"`   // "Ed25519", "SPHINCS+-256f"
	PublicKey  string    `json:"public_key"`  // base64-encoded
	ExpiresAt  *time.Time `json:"expires_at"` // nil = no expiry
	Status     string    `json:"status"`      // active / revoked
}

// EnvelopeLogEntry records an envelope exchange for audit.
type EnvelopeLogEntry struct {
	store.BaseModel
	EnvelopeID    uuid.UUID `json:"envelope_id"`
	SourceService string    `json:"source_service"`
	TargetService string    `json:"target_service"`
	Domain        string    `json:"domain"`
	Action        string    `json:"action"`
	Status        string    `json:"status"`
	ErrorMessage  string    `json:"error_message,omitempty"`
	DurationMs    int       `json:"duration_ms"`
}

// CapabilityRegistry manages service capabilities and grants.
type CapabilityRegistry struct {
	store BasaoStore
}

// NewCapabilityRegistry creates a new registry backed by a BasaoStore.
func NewCapabilityRegistry(s BasaoStore) *CapabilityRegistry {
	return &CapabilityRegistry{store: s}
}

// RegisterCapability registers a new capability for a service.
func (r *CapabilityRegistry) RegisterCapability(ctx context.Context, serviceID, name, description, version string) error {
	if serviceID == "" || name == "" {
		return errors.New("basao: service_id and capability name are required")
	}
	if err := validateCapabilityName(name); err != nil {
		return err
	}
	cap := &CapabilityData{
		BaseModel:   store.BaseModel{ID: store.GenNewID(), CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC()},
		ServiceID:   serviceID,
		Name:        name,
		Description: description,
		Version:     version,
		Status:      GrantStatusActive,
	}
	return r.store.RegisterCapability(ctx, cap)
}

// GrantCapability grants a capability from grantor to grantee.
func (r *CapabilityRegistry) GrantCapability(ctx context.Context, grantorID, granteeID, capability, grantedBy string, constraints json.RawMessage, expiresAt *time.Time) error {
	// Verify the grantor actually owns this capability.
	has, err := r.store.HasCapability(ctx, grantorID, capability)
	if err != nil {
		return fmt.Errorf("basao: check capability: %w", err)
	}
	if !has {
		return fmt.Errorf("basao: service %q does not own capability %q", grantorID, capability)
	}

	grant := &GrantData{
		BaseModel:   store.BaseModel{ID: store.GenNewID(), CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC()},
		GrantorID:   grantorID,
		GranteeID:   granteeID,
		Capability:  capability,
		Constraints: constraints,
		ExpiresAt:   expiresAt,
		Status:      GrantStatusActive,
		GrantedBy:   grantedBy,
	}
	return r.store.GrantCapability(ctx, grant)
}

// RevokeGrant revokes a capability grant.
func (r *CapabilityRegistry) RevokeGrant(ctx context.Context, grantID uuid.UUID) error {
	return r.store.RevokeGrant(ctx, grantID)
}

// CheckAccess verifies that a service has an active, non-expired grant for a capability.
func (r *CapabilityRegistry) CheckAccess(ctx context.Context, serviceID, capability string) (bool, *GrantConstraints, error) {
	grant, err := r.store.GetActiveGrant(ctx, serviceID, capability)
	if err != nil {
		return false, nil, err
	}
	if grant == nil {
		return false, nil, nil
	}

	// Check expiry.
	if grant.ExpiresAt != nil && grant.ExpiresAt.Before(time.Now().UTC()) {
		return false, nil, nil
	}

	// Parse constraints.
	var constraints GrantConstraints
	if len(grant.Constraints) > 0 {
		if err := json.Unmarshal(grant.Constraints, &constraints); err != nil {
			return false, nil, fmt.Errorf("basao: parse constraints: %w", err)
		}
	}

	return true, &constraints, nil
}

// ValidateEnvelopeAccess checks that all capabilities required by the envelope are granted.
func (r *CapabilityRegistry) ValidateEnvelopeAccess(ctx context.Context, env *IntentEnvelope) error {
	for _, cap := range env.CapabilitiesRequired {
		ok, _, err := r.CheckAccess(ctx, env.SourceService, cap)
		if err != nil {
			return fmt.Errorf("basao: check access for %q: %w", cap, err)
		}
		if !ok {
			return fmt.Errorf("basao: service %q lacks capability %q", env.SourceService, cap)
		}
	}
	return nil
}

// validateCapabilityName ensures capability names follow the dotted namespace format.
func validateCapabilityName(name string) error {
	parts := strings.Split(name, ".")
	if len(parts) < 2 {
		return fmt.Errorf("basao: capability name %q must have at least two segments (e.g. 'finance.transfer')", name)
	}
	for _, p := range parts {
		if p == "" {
			return fmt.Errorf("basao: capability name %q has empty segment", name)
		}
	}
	return nil
}
