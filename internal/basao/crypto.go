package basao

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
)

// SignatureAlgorithm constants.
const (
	AlgorithmEd25519 = "Ed25519"
	// Future: AlgorithmSPHINCSPlus = "SPHINCS+-256f"
	// Future: AlgorithmMLDSA       = "ML-DSA-65"
)

// KeyPair holds a public/private key pair for envelope signing.
type KeyPair struct {
	Algorithm  string
	PublicKey  ed25519.PublicKey
	PrivateKey ed25519.PrivateKey
}

// GenerateKeyPair creates a new Ed25519 key pair for a service.
func GenerateKeyPair() (*KeyPair, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("basao: generate key pair: %w", err)
	}
	return &KeyPair{
		Algorithm:  AlgorithmEd25519,
		PublicKey:  pub,
		PrivateKey: priv,
	}, nil
}

// PublicKeyBase64 returns the base64-encoded public key.
func (kp *KeyPair) PublicKeyBase64() string {
	return base64.StdEncoding.EncodeToString(kp.PublicKey)
}

// SignEnvelope signs an IntentEnvelope using Ed25519 and populates its Signature field.
func SignEnvelope(env *IntentEnvelope, signerID string, kp *KeyPair) error {
	if kp.PrivateKey == nil {
		return errors.New("basao: private key required for signing")
	}

	signable, err := env.SignableBytes()
	if err != nil {
		return fmt.Errorf("basao: get signable bytes: %w", err)
	}

	sig := ed25519.Sign(kp.PrivateKey, signable)

	env.Signature = EnvelopeSignature{
		Algorithm: AlgorithmEd25519,
		SignerID:  signerID,
		Value:     base64.StdEncoding.EncodeToString(sig),
	}

	return nil
}

// VerifyEnvelope verifies the Ed25519 signature on an IntentEnvelope.
func VerifyEnvelope(env *IntentEnvelope, publicKey ed25519.PublicKey) error {
	if env.Signature.Algorithm != AlgorithmEd25519 {
		return fmt.Errorf("basao: unsupported signature algorithm: %s", env.Signature.Algorithm)
	}

	sigBytes, err := base64.StdEncoding.DecodeString(env.Signature.Value)
	if err != nil {
		return fmt.Errorf("basao: decode signature: %w", err)
	}

	signable, err := env.SignableBytes()
	if err != nil {
		return fmt.Errorf("basao: get signable bytes: %w", err)
	}

	if !ed25519.Verify(publicKey, signable, sigBytes) {
		return errors.New("basao: signature verification failed — envelope may have been tampered with")
	}

	return nil
}

// DecodePublicKey decodes a base64-encoded Ed25519 public key.
func DecodePublicKey(b64 string) (ed25519.PublicKey, error) {
	data, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return nil, fmt.Errorf("basao: decode public key: %w", err)
	}
	if len(data) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("basao: invalid public key size: got %d, want %d", len(data), ed25519.PublicKeySize)
	}
	return ed25519.PublicKey(data), nil
}
