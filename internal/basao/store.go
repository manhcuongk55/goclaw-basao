package basao

import (
	"context"

	"github.com/google/uuid"
)

// BasaoStore defines the persistence interface for the Basao Protocol.
// Follows GoClaw's store pattern: interface in store package, pg/ implementation.
type BasaoStore interface {
	// Capabilities
	RegisterCapability(ctx context.Context, cap *CapabilityData) error
	HasCapability(ctx context.Context, serviceID, capability string) (bool, error)
	ListCapabilities(ctx context.Context, serviceID string) ([]CapabilityData, error)

	// Grants
	GrantCapability(ctx context.Context, grant *GrantData) error
	RevokeGrant(ctx context.Context, grantID uuid.UUID) error
	GetActiveGrant(ctx context.Context, granteeID, capability string) (*GrantData, error)
	ListGrants(ctx context.Context, serviceID string) ([]GrantData, error)

	// Public Keys
	StorePublicKey(ctx context.Context, key *PublicKeyData) error
	GetPublicKey(ctx context.Context, serviceID, algorithm string) (*PublicKeyData, error)
	ListPublicKeys(ctx context.Context, serviceID string) ([]PublicKeyData, error)
	RevokePublicKey(ctx context.Context, keyID uuid.UUID) error

	// Envelope Audit Log
	LogEnvelope(ctx context.Context, entry *EnvelopeLogEntry) error
	ListEnvelopeLogs(ctx context.Context, opts EnvelopeLogFilter) ([]EnvelopeLogEntry, error)
	GetEnvelopeLog(ctx context.Context, envelopeID uuid.UUID) (*EnvelopeLogEntry, error)
}

// EnvelopeLogFilter specifies filters for querying envelope logs.
type EnvelopeLogFilter struct {
	SourceService string
	TargetService string
	Domain        string
	Status        string
	Limit         int
	Offset        int
}
