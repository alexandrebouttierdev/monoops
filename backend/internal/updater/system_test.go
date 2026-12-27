package updater

import (
	"bytes"
	"context"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func healthHandler(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/api/v1/health" {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	_, _ = w.Write([]byte(`{"status":"degraded","version":"3.3.0","database":"ok","collectors":{}}`))
}

func TestHealthClient(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(healthHandler))
	defer server.Close()
	client, err := NewHealthClient(strings.TrimPrefix(server.URL, "http://"), "")
	if err != nil {
		t.Fatal(err)
	}
	if health, err := client.Probe(context.Background()); err != nil || health != (Health{Version: "3.3.0", Database: "ok"}) {
		t.Errorf("got %+v, %v", health, err)
	}
}

func TestHealthClientAddress(t *testing.T) {
	for listen, want := range map[string]string{
		":8080": "http://127.0.0.1:8080/api/v1/health", "0.0.0.0:80": "http://127.0.0.1:80/api/v1/health",
		"[::]:8080": "http://[::1]:8080/api/v1/health", "192.0.2.1:8080": "http://192.0.2.1:8080/api/v1/health",
		"localhost:8080": "http://localhost:8080/api/v1/health",
	} {
		client, err := NewHealthClient(listen, "")
		if err != nil || client.address != want {
			t.Errorf("%s: got %v, %v", listen, client, err)
		}
	}
	if _, err := NewHealthClient("8080", ""); err == nil {
		t.Error("an address without a port must be refused")
	}
}

// The certificate names another host than the local address: it is compared
// with the configured one instead.
func TestHealthClientPinsTheConfiguredCertificate(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(healthHandler))
	defer server.Close()
	write := func(raw []byte) string {
		path := filepath.Join(t.TempDir(), "certificate.pem")
		if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: raw}), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	address := strings.TrimPrefix(server.URL, "https://")
	client, err := NewHealthClient(address, write(server.Certificate().Raw))
	if err != nil {
		t.Fatal(err)
	}
	if health, err := client.Probe(context.Background()); err != nil || health.Version != "3.3.0" {
		t.Errorf("got %+v, %v", health, err)
	}
	other, err := NewHealthClient(address, otherCertificate(t))
	if err != nil {
		t.Fatal(err)
	}
	if health, err := other.Probe(context.Background()); err == nil {
		t.Errorf("another certificate must be refused: %+v", health)
	}
}

func TestParseState(t *testing.T) {
	for output, want := range map[string]ServiceState{
		"ActiveState=active\nNRestarts=0\n":     {},
		"NRestarts=4\nActiveState=activating\n": {Restarts: 4},
		"ActiveState=failed\nNRestarts=5\n":     {Failed: true, Restarts: 5},
	} {
		if got, err := parseState(output); err != nil || got != want {
			t.Errorf("%q: got %+v, %v", output, got, err)
		}
	}
	for _, output := range []string{"", "ActiveState=active\nNRestarts=many\n"} {
		if _, err := parseState(output); err == nil {
			t.Errorf("%q must be refused", output)
		}
	}
}

func install(t *testing.T, ctx context.Context, script string) (string, error) {
	t.Helper()
	directory := t.TempDir()
	if err := os.WriteFile(filepath.Join(directory, "install.sh"), []byte(script), 0o600); err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	err := ScriptInstaller{Output: &output}.Install(ctx, directory)
	return strings.ReplaceAll(output.String(), directory, "PAYLOAD"), err
}

func TestScriptInstaller(t *testing.T) {
	t.Setenv("MONOOPS_ADMIN_PASSWORD", "a-password-of-the-manager")
	output, err := install(t, context.Background(), `echo "arguments: $*"; env`)
	if err != nil || !strings.Contains(output, "arguments: --payload PAYLOAD\n") {
		t.Errorf("got %q, %v", output, err)
	}
	if strings.Contains(output, "MONOOPS_") {
		t.Error("the configuration of the Manager must not reach the script")
	}
	_, err = install(t, context.Background(), `echo "[MonoOps] ERREUR : compte absent" >&2; echo "suite"; exit 3`)
	if err == nil || err.Error() != "exit status 3: compte absent" {
		t.Errorf("the reason must be kept: %v", err)
	}
}

func TestScriptInstallerStopsWithItsChildren(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "marker")
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	started := time.Now()
	if _, err := install(t, ctx, "(sleep 2; touch "+marker+") & wait"); err == nil {
		t.Error("a stopped installation is a failure")
	}
	if time.Since(started) > 1500*time.Millisecond {
		t.Error("the installer was not stopped")
	}
	time.Sleep(2200*time.Millisecond - time.Since(started))
	if _, err := os.Stat(marker); err == nil {
		t.Error("a child outlived the installer")
	}
}
