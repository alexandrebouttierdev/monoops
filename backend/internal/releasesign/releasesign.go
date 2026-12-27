// Package releasesign signs and verifies the checksums of a release
// (SHA256SUMS) with Ed25519. SHA256SUMS lies next to the archives: alone, it
// detects a damaged download, not a forged release.
package releasesign

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	_ "embed"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
)

// embeddedKeys are the public keys this build trusts.
//
//go:embed release_keys.pub
var embeddedKeys string

var (
	// ErrNoTrustedKey: this build trusts no key, so it accepts no release.
	ErrNoTrustedKey = errors.New("no release signing key is compiled into this build")
	// ErrInvalidSignature: no trusted key made this signature.
	ErrInvalidSignature = errors.New("the release signature is invalid")
	errInvalidKey       = errors.New("not an Ed25519 key in base64")
)

// TrustedKeys returns the keys compiled into this build.
func TrustedKeys() ([]ed25519.PublicKey, error) { return ParseKeys(embeddedKeys) }

// ParseKeys reads one base64 public key per line; blank lines and lines
// starting with # are ignored.
func ParseKeys(text string) ([]ed25519.PublicKey, error) {
	var keys []ed25519.PublicKey
	for number, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, err := base64.StdEncoding.Strict().DecodeString(line)
		if err != nil || len(key) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("line %d: %w", number+1, errInvalidKey)
		}
		keys = append(keys, ed25519.PublicKey(key))
	}
	if len(keys) == 0 {
		return nil, ErrNoTrustedKey
	}
	return keys, nil
}

// Verify checks a signature file (base64) of the message against the keys.
func Verify(keys []ed25519.PublicKey, message, signatureFile []byte) error {
	if len(keys) == 0 {
		return ErrNoTrustedKey
	}
	signature, err := base64.StdEncoding.Strict().DecodeString(string(bytes.TrimSpace(signatureFile)))
	if err != nil || len(signature) != ed25519.SignatureSize {
		return ErrInvalidSignature
	}
	for _, key := range keys {
		if ed25519.Verify(key, message, signature) {
			return nil
		}
	}
	return ErrInvalidSignature
}

// GenerateKey returns a new key pair in base64. The private key is the
// 32-byte Ed25519 seed.
func GenerateKey() (public, private string, err error) {
	key, secret, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", fmt.Errorf("generate the key: %w", err)
	}
	return base64.StdEncoding.EncodeToString(key), base64.StdEncoding.EncodeToString(secret.Seed()), nil
}

// Sign returns the signature file of the message, and the public key that
// verifies it. The errors never quote the private key.
func Sign(private string, message []byte) ([]byte, ed25519.PublicKey, error) {
	seed, err := base64.StdEncoding.Strict().DecodeString(strings.TrimSpace(private))
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, nil, fmt.Errorf("private key: %w", errInvalidKey)
	}
	key := ed25519.NewKeyFromSeed(seed)
	signature := base64.StdEncoding.EncodeToString(ed25519.Sign(key, message))
	return []byte(signature + "\n"), key.Public().(ed25519.PublicKey), nil
}
