package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadSettingsReadsTheShippedConfiguration(t *testing.T) {
	loaded, err := loadSettings(filepath.Join("..", "..", "..", "deployments", "config"))
	if err != nil {
		t.Fatal(err)
	}
	if want := (settings{databasePath: "/var/lib/monoops/monoops.db", httpAddress: ":8080"}); loaded != want {
		t.Errorf("got %+v, want %+v", loaded, want)
	}
}

func TestLoadSettingsPrefersTheEnvironment(t *testing.T) {
	directory := t.TempDir()
	if err := os.WriteFile(filepath.Join(directory, "manager.yaml"), []byte("database_path: /srv/a.db\nhttp_address: 192.0.2.1:8443\ntls_cert_file: /etc/a.pem\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("MONOOPS_DATABASE_PATH", "/srv/b.db")
	loaded, err := loadSettings(directory)
	if want := (settings{databasePath: "/srv/b.db", httpAddress: "192.0.2.1:8443", tlsCertFile: "/etc/a.pem"}); err != nil || loaded != want {
		t.Errorf("got %+v, %v", loaded, err)
	}
	t.Setenv("MONOOPS_DATABASE_PATH", "data/monoops.db")
	if _, err := loadSettings(directory); err == nil {
		t.Error("a relative path depends on the working directory: it must be refused")
	}
	if _, err := loadSettings(t.TempDir()); err == nil {
		t.Error("without a configuration nothing must be guessed")
	}
}
