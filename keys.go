package probatio

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"os"
)

// GenerateKeypair creates a fresh Ed25519 assessor keypair.
func GenerateKeypair() (ed25519.PublicKey, ed25519.PrivateKey, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("probatio: generate ed25519 keypair: %w", err)
	}
	return pub, priv, nil
}

// KeyID returns the deterministic SHA-256 hex fingerprint of an Ed25519 public key.
func KeyID(pub ed25519.PublicKey) (string, error) {
	if len(pub) != ed25519.PublicKeySize {
		return "", fmt.Errorf("%w: invalid Ed25519 public key length %d", ErrInvalidInput, len(pub))
	}
	sum := sha256.Sum256(pub)
	return "ed25519:" + hex.EncodeToString(sum[:16]), nil
}

// EncodePrivateKeyPEM encodes an Ed25519 private key in PKCS#8 PEM format.
func EncodePrivateKeyPEM(priv ed25519.PrivateKey) ([]byte, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("%w: invalid Ed25519 private key length %d", ErrInvalidInput, len(priv))
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("%w: marshal private key: %v", ErrInvalidInput, err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

// EncodePublicKeyPEM encodes an Ed25519 public key in PKIX PEM format.
func EncodePublicKeyPEM(pub ed25519.PublicKey) ([]byte, error) {
	if len(pub) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("%w: invalid Ed25519 public key length %d", ErrInvalidInput, len(pub))
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, fmt.Errorf("%w: marshal public key: %v", ErrInvalidInput, err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), nil
}

// ParsePrivateKeyPEM parses an Ed25519 private key from PKCS#8 PEM bytes.
func ParsePrivateKeyPEM(pemBytes []byte) (ed25519.PrivateKey, error) {
	block, rest := pem.Decode(pemBytes)
	if block == nil {
		return nil, fmt.Errorf("%w: invalid private key PEM", ErrInvalidInput)
	}
	if len(trimWhitespace(rest)) > 0 {
		return nil, fmt.Errorf("%w: unexpected trailing data in private key PEM", ErrInvalidInput)
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%w: parse PKCS#8 private key: %v", ErrInvalidInput, err)
	}
	priv, ok := parsed.(ed25519.PrivateKey)
	if !ok || len(priv) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("%w: PEM does not contain an Ed25519 private key", ErrInvalidInput)
	}
	return priv, nil
}

// ParsePublicKeyPEM parses an Ed25519 public key from PKIX PEM bytes.
func ParsePublicKeyPEM(pemBytes []byte) (ed25519.PublicKey, error) {
	block, rest := pem.Decode(pemBytes)
	if block == nil {
		return nil, fmt.Errorf("%w: invalid public key PEM", ErrInvalidInput)
	}
	if len(trimWhitespace(rest)) > 0 {
		return nil, fmt.Errorf("%w: unexpected trailing data in public key PEM", ErrInvalidInput)
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%w: parse PKIX public key: %v", ErrInvalidInput, err)
	}
	pub, ok := parsed.(ed25519.PublicKey)
	if !ok || len(pub) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("%w: PEM does not contain an Ed25519 public key", ErrInvalidInput)
	}
	return pub, nil
}

// LoadPrivateKeyFile reads and parses a local Ed25519 private key PEM file.
func LoadPrivateKeyFile(path string) (ed25519.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("probatio: read private key: %w", err)
	}
	return ParsePrivateKeyPEM(data)
}

// LoadPublicKeyFile reads and parses an independently pinned Ed25519 public key PEM file.
func LoadPublicKeyFile(path string) (ed25519.PublicKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("probatio: read public key: %w", err)
	}
	return ParsePublicKeyPEM(data)
}

func trimWhitespace(b []byte) []byte {
	start := 0
	for start < len(b) && (b[start] == ' ' || b[start] == '\t' || b[start] == '\n' || b[start] == '\r') {
		start++
	}
	end := len(b)
	for end > start && (b[end-1] == ' ' || b[end-1] == '\t' || b[end-1] == '\n' || b[end-1] == '\r') {
		end--
	}
	return b[start:end]
}
