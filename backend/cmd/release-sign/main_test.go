package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"monoops/backend/internal/releasesign"
)

func TestGenerate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "key")
	var output bytes.Buffer
	if err := run([]string{"generate", path}, &output, ""); err != nil {
		t.Fatal(err)
	}
	private, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if info, _ := os.Stat(path); info.Mode().Perm() != 0o600 {
		t.Errorf("mode = %v", info.Mode())
	}
	if strings.Contains(output.String(), strings.TrimSpace(string(private))) {
		t.Error("the private key must not be printed")
	}
	keys, err := releasesign.ParseKeys(output.String())
	if err != nil {
		t.Fatal(err)
	}
	signature, _, err := releasesign.Sign(string(private), []byte("m"))
	if err != nil || releasesign.Verify(keys, []byte("m"), signature) != nil {
		t.Errorf("the pair does not match: %v", err)
	}
	if err := run([]string{"generate", path}, &output, ""); !errors.Is(err, os.ErrExist) {
		t.Errorf("an existing key must be kept: %v", err)
	}
}

// A key that monoops-updater does not trust must stop the release.
func TestSignRefusesAnUntrustedKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "SHA256SUMS")
	if err := os.WriteFile(path, []byte("sums"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, private, err := releasesign.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"", private} {
		if err := run([]string{"sign", path}, &bytes.Buffer{}, key); err == nil || (key != "" && strings.Contains(err.Error(), key)) {
			t.Errorf("got %v", err)
		}
		if _, err := os.Stat(path + ".sig"); !errors.Is(err, os.ErrNotExist) {
			t.Error("no signature must be written")
		}
	}
}
