package basao_test

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/nextlevelbuilder/goclaw/internal/basao"
)

func TestNewEnvelope(t *testing.T) {
	payload := json.RawMessage(`{"amount": 5000000, "currency": "VND"}`)
	env := basao.NewEnvelope("smile-home", "accounting-partner", "finance.transfer", basao.ActionRequest, payload)

	if env.BasaoVersion != basao.Version {
		t.Errorf("expected version %q, got %q", basao.Version, env.BasaoVersion)
	}
	if env.SourceService != "smile-home" {
		t.Errorf("expected source 'smile-home', got %q", env.SourceService)
	}
	if env.TargetService != "accounting-partner" {
		t.Errorf("expected target 'accounting-partner', got %q", env.TargetService)
	}
	if env.Intent.Domain != "finance.transfer" {
		t.Errorf("expected domain 'finance.transfer', got %q", env.Intent.Domain)
	}
	if env.Intent.Action != basao.ActionRequest {
		t.Errorf("expected action %q, got %q", basao.ActionRequest, env.Intent.Action)
	}
	if env.Status != basao.StatusPending {
		t.Errorf("expected status %q, got %q", basao.StatusPending, env.Status)
	}
	if err := env.Validate(); err != nil {
		t.Errorf("validate: unexpected error: %v", err)
	}
}

func TestEnvelopeValidation(t *testing.T) {
	tests := []struct {
		name    string
		modify  func(e *basao.IntentEnvelope)
		wantErr string
	}{
		{"missing domain", func(e *basao.IntentEnvelope) { e.Intent.Domain = "" }, "intent missing domain"},
		{"missing action", func(e *basao.IntentEnvelope) { e.Intent.Action = "" }, "intent missing action"},
		{"missing source", func(e *basao.IntentEnvelope) { e.SourceService = "" }, "missing source_service"},
		{"missing target", func(e *basao.IntentEnvelope) { e.TargetService = "" }, "missing target_service"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			env := basao.NewEnvelope("a", "b", "x.y", "request", json.RawMessage(`{"k":"v"}`))
			tt.modify(env)
			err := env.Validate()
			if err == nil {
				t.Fatal("expected error, got nil")
			}
			if got := err.Error(); got != "basao: "+tt.wantErr {
				t.Errorf("expected error containing %q, got %q", tt.wantErr, got)
			}
		})
	}
}

func TestResponseEnvelopeCorrelation(t *testing.T) {
	req := basao.NewEnvelope("a", "b", "finance.transfer", "request", json.RawMessage(`{}`))
	resp := basao.NewResponseEnvelope(req, "b", json.RawMessage(`{"status":"ok"}`))

	if resp.CorrelationID != req.CorrelationID {
		t.Errorf("correlation mismatch: req=%s resp=%s", req.CorrelationID, resp.CorrelationID)
	}
	if resp.TargetService != req.SourceService {
		t.Errorf("response target should be request source: got %q, want %q", resp.TargetService, req.SourceService)
	}
}

func TestMarshalUnmarshal(t *testing.T) {
	env := basao.NewEnvelope("a", "b", "test.domain", "request", json.RawMessage(`{"foo":"bar"}`))
	data, err := env.Marshal()
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}

	restored, err := basao.UnmarshalEnvelope(data)
	if err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if restored.EnvelopeID != env.EnvelopeID {
		t.Errorf("envelope ID mismatch: got %s, want %s", restored.EnvelopeID, env.EnvelopeID)
	}
	if restored.Intent.Domain != env.Intent.Domain {
		t.Errorf("domain mismatch: got %q, want %q", restored.Intent.Domain, env.Intent.Domain)
	}
}

func TestSignAndVerify(t *testing.T) {
	kp, err := basao.GenerateKeyPair()
	if err != nil {
		t.Fatalf("generate key pair: %v", err)
	}

	env := basao.NewEnvelope("svc-a", "svc-b", "test.action", "request", json.RawMessage(`{"data":123}`))

	// Sign.
	if err := basao.SignEnvelope(env, "svc-a", kp); err != nil {
		t.Fatalf("sign: %v", err)
	}

	if env.Signature.Algorithm != basao.AlgorithmEd25519 {
		t.Errorf("expected algorithm %q, got %q", basao.AlgorithmEd25519, env.Signature.Algorithm)
	}
	if env.Signature.SignerID != "svc-a" {
		t.Errorf("expected signer 'svc-a', got %q", env.Signature.SignerID)
	}
	if env.Signature.Value == "" {
		t.Error("expected non-empty signature value")
	}

	// Verify with correct key.
	if err := basao.VerifyEnvelope(env, kp.PublicKey); err != nil {
		t.Fatalf("verify: %v", err)
	}

	// Tamper with envelope — verification should fail.
	env.Intent.Domain = "tampered.domain"
	err = basao.VerifyEnvelope(env, kp.PublicKey)
	if err == nil {
		t.Fatal("expected verification failure after tampering")
	}
}

func TestSignAndVerifyWithDifferentKey(t *testing.T) {
	kp1, _ := basao.GenerateKeyPair()
	kp2, _ := basao.GenerateKeyPair()

	env := basao.NewEnvelope("a", "b", "test.x", "request", json.RawMessage(`{}`))
	basao.SignEnvelope(env, "a", kp1)

	// Verify with wrong key should fail.
	err := basao.VerifyEnvelope(env, kp2.PublicKey)
	if err == nil {
		t.Fatal("expected verification failure with wrong key")
	}
}

func TestDecodePublicKey(t *testing.T) {
	kp, _ := basao.GenerateKeyPair()
	b64 := kp.PublicKeyBase64()

	decoded, err := basao.DecodePublicKey(b64)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !decoded.Equal(kp.PublicKey) {
		t.Error("decoded key does not match original")
	}
}

func TestPrajnaAuditor(t *testing.T) {
	auditor := basao.NewPrajnaAuditor()
	ctx := context.Background()

	t.Run("passes normal envelope", func(t *testing.T) {
		env := basao.NewEnvelope("a", "b", "finance.transfer", "request", json.RawMessage(`{"amount":1000000}`))
		env.Signature.Value = "dummy" // avoid unsigned warning
		result := auditor.Audit(ctx, env)
		if result.Decision != basao.AuditPass {
			t.Errorf("expected PASS, got %s: %s", result.Decision, result.Reason)
		}
	})

	t.Run("rejects excessive amount", func(t *testing.T) {
		env := basao.NewEnvelope("a", "b", "finance.transfer", "request", json.RawMessage(`{"amount":99000000000}`))
		env.Signature.Value = "dummy"
		result := auditor.Audit(ctx, env)
		if result.Decision != basao.AuditReject {
			t.Errorf("expected REJECT for excessive amount, got %s", result.Decision)
		}
	})

	t.Run("flags self-transfer", func(t *testing.T) {
		env := basao.NewEnvelope("same-svc", "same-svc", "test.x", "request", json.RawMessage(`{"k":"v"}`))
		env.Signature.Value = "dummy"
		result := auditor.Audit(ctx, env)
		if result.Decision != basao.AuditRewrite {
			t.Errorf("expected REWRITE for self-transfer, got %s", result.Decision)
		}
	})

	t.Run("rejects empty payload", func(t *testing.T) {
		env := basao.NewEnvelope("a", "b", "test.x", "request", json.RawMessage(`{}`))
		env.Signature.Value = "dummy"
		result := auditor.Audit(ctx, env)
		if result.Decision != basao.AuditReject {
			t.Errorf("expected REJECT for empty payload, got %s", result.Decision)
		}
	})
}

func TestAdapterHandleEnvelope(t *testing.T) {
	kp, _ := basao.GenerateKeyPair()
	adapter := basao.NewAdapter("test-service", nil, kp)

	// Register a handler.
	adapter.RegisterHandler("test.domain", "request", func(ctx context.Context, env *basao.IntentEnvelope) (*basao.IntentEnvelope, error) {
		resp := basao.NewResponseEnvelope(env, "test-service", json.RawMessage(`{"result":"ok"}`))
		return resp, nil
	})

	env := basao.NewEnvelope("sender-svc", "test-service", "test.domain", "request", json.RawMessage(`{"data":1}`))

	// Sign with sender's key.
	senderKP, _ := basao.GenerateKeyPair()
	basao.SignEnvelope(env, "sender-svc", senderKP)

	resp, err := adapter.HandleEnvelope(context.Background(), env, senderKP.PublicKey)
	if err != nil {
		t.Fatalf("handle envelope: %v", err)
	}
	if resp == nil {
		t.Fatal("expected response, got nil")
	}
	if resp.CorrelationID != env.CorrelationID {
		t.Error("correlation ID mismatch in response")
	}
	if resp.Signature.Value == "" {
		t.Error("response should be signed")
	}
}

func TestAdapterRejectsUnknownIntent(t *testing.T) {
	adapter := basao.NewAdapter("svc", nil, nil)

	env := basao.NewEnvelope("a", "svc", "unknown.domain", "request", json.RawMessage(`{"x":1}`))
	_, err := adapter.HandleEnvelope(context.Background(), env, nil)
	if err == nil {
		t.Fatal("expected error for unknown intent")
	}
}

func TestCapabilityNameValidation(t *testing.T) {
	tests := []struct {
		name    string
		cap     string
		wantErr bool
	}{
		{"valid two segments", "finance.transfer", false},
		{"valid three segments", "finance.transfer.execute", false},
		{"single segment", "finance", true},
		{"empty segment", "finance..transfer", true},
	}

	// We test indirectly through RegisterCapability.
	registry := basao.NewCapabilityRegistry(nil)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := registry.RegisterCapability(context.Background(), "svc", tt.cap, "desc", "1.0")
			if tt.wantErr && err == nil {
				t.Error("expected error")
			}
			if !tt.wantErr && err != nil && err.Error() != "basao: service_id and capability name are required" {
				// Only fail if it's a name validation error, not a nil store error.
				if err.Error()[:6] == "basao:" {
					t.Errorf("unexpected error: %v", err)
				}
			}
		})
	}
}
