package releasesign

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
)

const checksums = "0123  monoops_3.3.0_linux_amd64.tar.gz\n"

func TestSignAndVerify(t *testing.T) {
	public, private, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	signature, signer, err := Sign(private+"\n", []byte(checksums))
	if err != nil {
		t.Fatal(err)
	}
	if base64.StdEncoding.EncodeToString(signer) != public {
		t.Error("Sign must name the public key of the pair")
	}
	other, _, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	// A rotation keeps the two keys for a while.
	keys, err := ParseKeys("# old then new\n" + other + "\n\n  " + public + "\n")
	if err != nil || len(keys) != 2 {
		t.Fatalf("got %d keys, %v", len(keys), err)
	}
	if err := Verify(keys, []byte(checksums), signature); err != nil {
		t.Errorf("a valid signature is refused: %v", err)
	}
	for name, test := range map[string]struct {
		keys      []ed25519.PublicKey
		message   string
		signature string
		want      error
	}{
		"changed checksums": {keys, strings.Replace(checksums, "0123", "4567", 1), string(signature), ErrInvalidSignature},
		"another version":   {keys, strings.Replace(checksums, "3.3.0", "3.4.0", 1), string(signature), ErrInvalidSignature},
		"unknown key":       {keys[:1], checksums, string(signature), ErrInvalidSignature},
		"empty signature":   {keys, checksums, "", ErrInvalidSignature},
		"not base64":        {keys, checksums, "<html>404</html>", ErrInvalidSignature},
		"no trusted key":    {nil, checksums, string(signature), ErrNoTrustedKey},
	} {
		if err := Verify(test.keys, []byte(test.message), []byte(test.signature)); !errors.Is(err, test.want) {
			t.Errorf("%s: got %v, want %v", name, err, test.want)
		}
	}
}

func TestParseKeysRefuses(t *testing.T) {
	if _, err := ParseKeys("# comment only\n"); !errors.Is(err, ErrNoTrustedKey) {
		t.Errorf("without a key: %v", err)
	}
	for _, text := range []string{"abcd", "not base64 !", base64.StdEncoding.EncodeToString(make([]byte, 31))} {
		if _, err := ParseKeys(text); err == nil || errors.Is(err, ErrNoTrustedKey) {
			t.Errorf("ParseKeys(%q) = %v", text, err)
		}
	}
}

// A malformed committed file must fail here, not on the updated machines.
func TestEmbeddedKeysAreReadable(t *testing.T) {
	if _, err := TrustedKeys(); err != nil && !errors.Is(err, ErrNoTrustedKey) {
		t.Fatal(err)
	}
}

func TestSignNeverQuotesThePrivateKey(t *testing.T) {
	const private = "c2VjcmV0LXNlY3JldA=="
	if _, _, err := Sign(private, []byte("m")); err == nil || strings.Contains(err.Error(), private) {
		t.Errorf("got %v", err)
	}
}
