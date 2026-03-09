package basao

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"time"

	"github.com/nextlevelbuilder/goclaw/internal/store"
)

// Transport handles sending and receiving Basao envelopes over the network.
type Transport struct {
	adapter  *Adapter
	auditor  *PrajnaAuditor
	store    BasaoStore
	client   *http.Client
	// endpoints maps service IDs to their Basao endpoint URLs.
	endpoints map[string]string
}

// NewTransport creates a new transport layer.
func NewTransport(adapter *Adapter, auditor *PrajnaAuditor, basaoStore BasaoStore) *Transport {
	return &Transport{
		adapter:   adapter,
		auditor:   auditor,
		store:     basaoStore,
		client:    &http.Client{Timeout: 30 * time.Second},
		endpoints: make(map[string]string),
	}
}

// RegisterEndpoint registers a remote service's Basao endpoint URL.
func (t *Transport) RegisterEndpoint(serviceID, url string) {
	t.endpoints[serviceID] = url
	slog.Info("basao.transport: endpoint registered", "service", serviceID, "url", url)
}

// Send sends an IntentEnvelope to the target service and returns the response.
func (t *Transport) Send(ctx context.Context, env *IntentEnvelope) (*IntentEnvelope, error) {
	start := time.Now()

	// Validate envelope.
	if err := env.Validate(); err != nil {
		return nil, fmt.Errorf("basao: send validation: %w", err)
	}

	// Prajna audit before sending.
	if t.auditor != nil {
		result := t.auditor.Audit(ctx, env)
		if result.Decision == AuditReject {
			t.logEnvelope(ctx, env, StatusRejected, result.Reason, time.Since(start))
			return nil, fmt.Errorf("basao: audit rejected: %s", result.Reason)
		}
	}

	// Sign the envelope.
	if t.adapter.keyPair != nil {
		if err := SignEnvelope(env, t.adapter.serviceID, t.adapter.keyPair); err != nil {
			return nil, fmt.Errorf("basao: sign envelope: %w", err)
		}
	}

	// Look up target endpoint.
	endpoint, ok := t.endpoints[env.TargetService]
	if !ok {
		t.logEnvelope(ctx, env, StatusFailed, "no endpoint for target service", time.Since(start))
		return nil, fmt.Errorf("basao: no endpoint registered for service %q", env.TargetService)
	}

	// Marshal and send.
	body, err := env.Marshal()
	if err != nil {
		return nil, fmt.Errorf("basao: marshal envelope: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint+"/basao/v1/envelope", bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("basao: create request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Basao-Version", Version)
	req.Header.Set("X-Basao-Source", t.adapter.serviceID)

	resp, err := t.client.Do(req)
	if err != nil {
		t.logEnvelope(ctx, env, StatusFailed, err.Error(), time.Since(start))
		return nil, fmt.Errorf("basao: send envelope: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		t.logEnvelope(ctx, env, StatusFailed, string(respBody), time.Since(start))
		return nil, fmt.Errorf("basao: target returned status %d: %s", resp.StatusCode, string(respBody))
	}

	// Parse response envelope.
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20)) // 1 MB limit
	if err != nil {
		return nil, fmt.Errorf("basao: read response: %w", err)
	}

	respEnv, err := UnmarshalEnvelope(respBody)
	if err != nil {
		return nil, fmt.Errorf("basao: unmarshal response: %w", err)
	}

	t.logEnvelope(ctx, env, StatusDelivered, "", time.Since(start))
	return respEnv, nil
}

// HandleIncoming processes an incoming envelope from a remote service.
// This is the HTTP handler target for POST /basao/v1/envelope.
func (t *Transport) HandleIncoming(ctx context.Context, body []byte) (*IntentEnvelope, error) {
	start := time.Now()

	env, err := UnmarshalEnvelope(body)
	if err != nil {
		return nil, fmt.Errorf("basao: handle incoming: %w", err)
	}

	// Prajna audit on incoming.
	if t.auditor != nil {
		result := t.auditor.Audit(ctx, env)
		if result.Decision == AuditReject {
			t.logEnvelope(ctx, env, StatusRejected, result.Reason, time.Since(start))
			return nil, fmt.Errorf("basao: audit rejected incoming: %s", result.Reason)
		}
	}

	// Resolve sender's public key.
	var senderKey ed25519.PublicKey
	if t.store != nil && env.Signature.SignerID != "" {
		keyData, err := t.store.GetPublicKey(ctx, env.Signature.SignerID, env.Signature.Algorithm)
		if err == nil && keyData != nil {
			pk, err := DecodePublicKey(keyData.PublicKey)
			if err == nil {
				senderKey = pk
			}
		}
	}

	// Process through adapter.
	resp, err := t.adapter.HandleEnvelope(ctx, env, senderKey)
	if err != nil {
		t.logEnvelope(ctx, env, StatusFailed, err.Error(), time.Since(start))
		return nil, err
	}

	t.logEnvelope(ctx, env, StatusAccepted, "", time.Since(start))
	return resp, nil
}

// ServeHTTP implements the HTTP handler for receiving Basao envelopes.
func (t *Transport) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
		return
	}

	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		http.Error(w, `{"error":"read body failed"}`, http.StatusBadRequest)
		return
	}

	resp, err := t.HandleIncoming(r.Context(), body)
	if err != nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Basao-Version", Version)
	if resp != nil {
		json.NewEncoder(w).Encode(resp)
	} else {
		json.NewEncoder(w).Encode(map[string]string{"status": "accepted"})
	}
}

// logEnvelope records an envelope exchange in the audit log.
func (t *Transport) logEnvelope(ctx context.Context, env *IntentEnvelope, status, errMsg string, duration time.Duration) {
	if t.store == nil {
		return
	}
	entry := &EnvelopeLogEntry{
		BaseModel: store.BaseModel{
			ID:        store.GenNewID(),
			CreatedAt: time.Now().UTC(),
			UpdatedAt: time.Now().UTC(),
		},
		EnvelopeID:    env.EnvelopeID,
		SourceService: env.SourceService,
		TargetService: env.TargetService,
		Domain:        env.Intent.Domain,
		Action:        env.Intent.Action,
		Status:        status,
		ErrorMessage:  errMsg,
		DurationMs:    int(duration.Milliseconds()),
	}
	if err := t.store.LogEnvelope(ctx, entry); err != nil {
		slog.Error("basao.transport: failed to log envelope", "error", err)
	}
}
