package basao

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"time"
)

// QuantumClient connects to the PennyLane Quantum Bridge service.
type QuantumClient struct {
	endpoint string
	client   *http.Client
}

// NewQuantumClient creates a client for the Basao Quantum Bridge.
// endpoint is the base URL, e.g. "http://localhost:8791"
func NewQuantumClient(endpoint string) *QuantumClient {
	return &QuantumClient{
		endpoint: endpoint,
		client:   &http.Client{Timeout: 60 * time.Second},
	}
}

// --- API Response Types ---

// QKDResult is the result of a BB84 quantum key distribution.
type QKDResult struct {
	Key           string  `json:"key"`
	KeyLengthBits int     `json:"key_length_bits"`
	TotalQubits   int     `json:"total_qubits_used"`
	MatchedBases  int     `json:"matched_bases"`
	ErrorRate     float64 `json:"error_rate"`
	Secure        bool    `json:"secure"`
	Protocol      string  `json:"protocol"`
}

// QuantumSignature is the result of quantum-enhanced signing.
type QuantumSignature struct {
	Algorithm         string `json:"algorithm"`
	ClassicalHash     string `json:"classical_hash"`
	QuantumHash       string `json:"quantum_hash"`
	Nonce             string `json:"nonce"`
	CombinedSignature string `json:"combined_signature"`
}

// QuantumHealthStatus gives the quantum bridge's current status.
type QuantumHealthStatus struct {
	Status           string   `json:"status"`
	Service          string   `json:"service"`
	PennyLaneVersion string   `json:"pennylane_version"`
	Device           string   `json:"device"`
	Capabilities     []string `json:"capabilities"`
}

// --- API Methods ---

// Health checks readiness of the quantum bridge.
func (qc *QuantumClient) Health(ctx context.Context) (*QuantumHealthStatus, error) {
	var result QuantumHealthStatus
	if err := qc.post(ctx, "/quantum/v1/health", nil, &result); err != nil {
		return nil, err
	}
	return &result, nil
}

// GenerateRandomBytes generates quantum random bytes via QRNG.
func (qc *QuantumClient) GenerateRandomBytes(ctx context.Context, nBytes int) (string, error) {
	req := map[string]int{"n_bytes": nBytes}
	var result struct {
		RandomHex string `json:"random_hex"`
	}
	if err := qc.post(ctx, "/quantum/v1/random", req, &result); err != nil {
		return "", err
	}
	return result.RandomHex, nil
}

// DistributeKey performs BB84 quantum key distribution.
func (qc *QuantumClient) DistributeKey(ctx context.Context, keyLengthBits int) (*QKDResult, error) {
	req := map[string]int{"key_length": keyLengthBits}
	var result QKDResult
	if err := qc.post(ctx, "/quantum/v1/qkd", req, &result); err != nil {
		return nil, err
	}
	if !result.Secure {
		slog.Warn("basao.quantum: QKD detected potential eavesdropper",
			"error_rate", result.ErrorRate,
			"threshold", 0.11,
		)
	}
	return &result, nil
}

// QuantumHash creates a quantum-enhanced hash of data.
func (qc *QuantumClient) QuantumHash(ctx context.Context, data string, nQubits int) (string, error) {
	req := map[string]any{"data": data, "n_qubits": nQubits}
	var result struct {
		QuantumHash string `json:"quantum_hash"`
	}
	if err := qc.post(ctx, "/quantum/v1/hash", req, &result); err != nil {
		return "", err
	}
	return result.QuantumHash, nil
}

// SignEnvelope creates a quantum-enhanced signature for an envelope.
func (qc *QuantumClient) SignEnvelope(ctx context.Context, envelopeJSON string, privateSeed string) (*QuantumSignature, error) {
	req := map[string]string{"envelope": envelopeJSON, "private_seed": privateSeed}
	var result QuantumSignature
	if err := qc.post(ctx, "/quantum/v1/sign", req, &result); err != nil {
		return nil, err
	}
	return &result, nil
}

// VerifySignature verifies a quantum-enhanced signature.
func (qc *QuantumClient) VerifySignature(ctx context.Context, envelopeJSON string, sig *QuantumSignature, privateSeed string) (bool, error) {
	req := map[string]any{
		"envelope":     envelopeJSON,
		"signature":    sig,
		"private_seed": privateSeed,
	}
	var result struct {
		Valid bool `json:"valid"`
	}
	if err := qc.post(ctx, "/quantum/v1/verify", req, &result); err != nil {
		return false, err
	}
	return result.Valid, nil
}

// --- Internal HTTP helper ---

func (qc *QuantumClient) post(ctx context.Context, path string, body any, result any) error {
	var bodyReader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return fmt.Errorf("basao.quantum: marshal request: %w", err)
		}
		bodyReader = bytes.NewReader(data)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, qc.endpoint+path, bodyReader)
	if err != nil {
		return fmt.Errorf("basao.quantum: create request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := qc.client.Do(req)
	if err != nil {
		return fmt.Errorf("basao.quantum: request failed (is the quantum bridge running?): %w", err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("basao.quantum: read response: %w", err)
	}

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("basao.quantum: bridge returned %d: %s", resp.StatusCode, string(respBody))
	}

	if result != nil {
		if err := json.Unmarshal(respBody, result); err != nil {
			return fmt.Errorf("basao.quantum: parse response: %w", err)
		}
	}

	return nil
}
