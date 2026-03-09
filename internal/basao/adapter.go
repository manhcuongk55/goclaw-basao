package basao

import (
	"context"
	"fmt"
	"log/slog"
	"sync"
)

// IntentHandler processes a specific intent domain+action and returns a response payload.
type IntentHandler func(ctx context.Context, env *IntentEnvelope) (*IntentEnvelope, error)

// Adapter is the per-service component that translates between Intent Envelopes
// and local business logic. It is the ONLY component that touches the local database.
type Adapter struct {
	serviceID string
	handlers  map[string]IntentHandler // key: "domain:action"
	registry  *CapabilityRegistry
	keyPair   *KeyPair
	mu        sync.RWMutex
}

// NewAdapter creates a new Basao Adapter for a service.
func NewAdapter(serviceID string, registry *CapabilityRegistry, kp *KeyPair) *Adapter {
	return &Adapter{
		serviceID: serviceID,
		handlers:  make(map[string]IntentHandler),
		registry:  registry,
		keyPair:   kp,
	}
}

// ServiceID returns this adapter's service identifier.
func (a *Adapter) ServiceID() string { return a.serviceID }

// RegisterHandler registers a handler for a specific domain+action pair.
func (a *Adapter) RegisterHandler(domain, action string, handler IntentHandler) {
	a.mu.Lock()
	defer a.mu.Unlock()
	key := domain + ":" + action
	a.handlers[key] = handler
	slog.Info("basao.adapter: registered handler", "service", a.serviceID, "intent", key)
}

// HandleEnvelope processes an incoming Intent Envelope through the full pipeline:
// 1. Validate envelope structure
// 2. Verify cryptographic signature
// 3. Check capability access
// 4. Route to registered handler
// 5. Sign and return response
func (a *Adapter) HandleEnvelope(ctx context.Context, env *IntentEnvelope, senderPublicKey []byte) (*IntentEnvelope, error) {
	// Step 1: Validate.
	if err := env.Validate(); err != nil {
		return nil, fmt.Errorf("basao: validation failed: %w", err)
	}

	// Step 2: Verify signature (if sender key provided).
	if len(senderPublicKey) > 0 {
		if err := VerifyEnvelope(env, senderPublicKey); err != nil {
			slog.Warn("basao.security: envelope signature verification failed",
				"envelope_id", env.EnvelopeID,
				"source", env.SourceService,
				"error", err,
			)
			return nil, fmt.Errorf("basao: signature verification failed: %w", err)
		}
	}

	// Step 3: Check capability access.
	if a.registry != nil {
		if err := a.registry.ValidateEnvelopeAccess(ctx, env); err != nil {
			slog.Warn("basao.security: capability access denied",
				"envelope_id", env.EnvelopeID,
				"source", env.SourceService,
				"capabilities", env.CapabilitiesRequired,
				"error", err,
			)
			return nil, fmt.Errorf("basao: access denied: %w", err)
		}
	}

	// Step 4: Route to handler.
	a.mu.RLock()
	key := env.Intent.Domain + ":" + env.Intent.Action
	handler, ok := a.handlers[key]
	a.mu.RUnlock()

	if !ok {
		return nil, fmt.Errorf("basao: no handler registered for intent %q in service %q", key, a.serviceID)
	}

	resp, err := handler(ctx, env)
	if err != nil {
		slog.Error("basao.adapter: handler failed",
			"service", a.serviceID,
			"intent", key,
			"envelope_id", env.EnvelopeID,
			"error", err,
		)
		return nil, fmt.Errorf("basao: handler error: %w", err)
	}

	// Step 5: Sign response.
	if resp != nil && a.keyPair != nil {
		if err := SignEnvelope(resp, a.serviceID, a.keyPair); err != nil {
			return nil, fmt.Errorf("basao: sign response: %w", err)
		}
	}

	slog.Info("basao.adapter: envelope processed",
		"service", a.serviceID,
		"intent", key,
		"envelope_id", env.EnvelopeID,
	)

	return resp, nil
}

// ListHandlers returns all registered handler keys for debugging/introspection.
func (a *Adapter) ListHandlers() []string {
	a.mu.RLock()
	defer a.mu.RUnlock()
	keys := make([]string, 0, len(a.handlers))
	for k := range a.handlers {
		keys = append(keys, k)
	}
	return keys
}
