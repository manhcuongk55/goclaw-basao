// Package basao implements the Basao Protocol for secure, database-agnostic
// inter-service communication between micro-agentic systems.
//
// The protocol allows different products/services to exchange data through
// Intent Envelopes without exposing internal database schemas. Each service
// translates between envelopes and its own storage via a Basao Adapter.
package basao

import (
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/nextlevelbuilder/goclaw/internal/store"
)

// Protocol version.
const Version = "1.0"

// Intent action constants.
const (
	ActionRequest  = "request"
	ActionResponse = "response"
	ActionNotify   = "notify"
	ActionQuery    = "query"
)

// Envelope status constants.
const (
	StatusPending   = "pending"
	StatusDelivered = "delivered"
	StatusAccepted  = "accepted"
	StatusRejected  = "rejected"
	StatusFailed    = "failed"
)

// IntentEnvelope is the core message unit of the Basao Protocol.
// It carries an action intent without exposing any database schema.
type IntentEnvelope struct {
	store.BaseModel

	// Protocol version.
	BasaoVersion string `json:"basao_version"`

	// Unique envelope identifier.
	EnvelopeID uuid.UUID `json:"envelope_id"`

	// ISO 8601 timestamp.
	Timestamp time.Time `json:"timestamp"`

	// The intent payload (domain + action + data).
	Intent Intent `json:"intent"`

	// Capabilities required to process this envelope.
	CapabilitiesRequired []string `json:"capabilities_required"`

	// Cryptographic signature(s).
	Signature EnvelopeSignature `json:"signature"`

	// Where to send the response.
	ReplyTo string `json:"reply_to,omitempty"`

	// Correlation ID for request-response pairing.
	CorrelationID string `json:"correlation_id,omitempty"`

	// Processing status.
	Status string `json:"status"`

	// Source and target service identifiers.
	SourceService string `json:"source_service"`
	TargetService string `json:"target_service"`
}

// Intent describes what the sender wants to do, without any DB-specific details.
type Intent struct {
	// Domain namespace (e.g. "finance.transfer", "maintenance.quote").
	Domain string `json:"domain"`

	// Action type (request, response, notify, query).
	Action string `json:"action"`

	// Arbitrary payload — schema-free, domain-specific data.
	Payload json.RawMessage `json:"payload"`
}

// EnvelopeSignature holds classical + optional post-quantum signatures.
type EnvelopeSignature struct {
	// Classical signature algorithm (e.g. "Ed25519").
	Algorithm string `json:"algorithm"`

	// Signer identity (service key).
	SignerID string `json:"signer_id"`

	// Base64-encoded classical signature.
	Value string `json:"value"`

	// Optional post-quantum signature for hybrid mode.
	PostQuantumSignature *PostQuantumSig `json:"post_quantum_signature,omitempty"`
}

// PostQuantumSig holds a post-quantum cryptographic signature.
type PostQuantumSig struct {
	Algorithm string `json:"algorithm"` // e.g. "SPHINCS+-256f"
	Value     string `json:"value"`     // base64-encoded
}

// NewEnvelope creates a new IntentEnvelope with defaults populated.
func NewEnvelope(sourceService, targetService, domain, action string, payload json.RawMessage) *IntentEnvelope {
	id := store.GenNewID()
	now := time.Now().UTC()
	return &IntentEnvelope{
		BaseModel: store.BaseModel{
			ID:        id,
			CreatedAt: now,
			UpdatedAt: now,
		},
		BasaoVersion:  Version,
		EnvelopeID:    id,
		Timestamp:     now,
		Intent:        Intent{Domain: domain, Action: action, Payload: payload},
		Status:        StatusPending,
		SourceService: sourceService,
		TargetService: targetService,
		CorrelationID: id.String(),
	}
}

// NewResponseEnvelope creates a response envelope correlated to a request.
func NewResponseEnvelope(request *IntentEnvelope, responderService string, payload json.RawMessage) *IntentEnvelope {
	env := NewEnvelope(responderService, request.SourceService, request.Intent.Domain, ActionResponse, payload)
	env.CorrelationID = request.CorrelationID
	return env
}

// Validate checks that required envelope fields are present.
func (e *IntentEnvelope) Validate() error {
	if e.BasaoVersion == "" {
		return errors.New("basao: envelope missing version")
	}
	if e.EnvelopeID == uuid.Nil {
		return errors.New("basao: envelope missing ID")
	}
	if e.Intent.Domain == "" {
		return errors.New("basao: intent missing domain")
	}
	if e.Intent.Action == "" {
		return errors.New("basao: intent missing action")
	}
	if e.SourceService == "" {
		return errors.New("basao: envelope missing source_service")
	}
	if e.TargetService == "" {
		return errors.New("basao: envelope missing target_service")
	}
	return nil
}

// SignableBytes returns the canonical byte representation used for signing.
// It serialises the envelope with the signature field zeroed out.
func (e *IntentEnvelope) SignableBytes() ([]byte, error) {
	// Create a copy with signature cleared so the hash is deterministic.
	copy := *e
	copy.Signature = EnvelopeSignature{}
	return json.Marshal(copy)
}

// Marshal serialises the envelope to JSON.
func (e *IntentEnvelope) Marshal() ([]byte, error) {
	return json.Marshal(e)
}

// UnmarshalEnvelope deserialises an IntentEnvelope from JSON.
func UnmarshalEnvelope(data []byte) (*IntentEnvelope, error) {
	var env IntentEnvelope
	if err := json.Unmarshal(data, &env); err != nil {
		return nil, fmt.Errorf("basao: unmarshal envelope: %w", err)
	}
	if err := env.Validate(); err != nil {
		return nil, err
	}
	return &env, nil
}
