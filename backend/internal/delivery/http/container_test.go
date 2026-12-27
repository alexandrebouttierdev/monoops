package httpdelivery

import (
	"encoding/json"
	"net/http"
	"testing"

	"monoops/backend/internal/usecase"

	"go.uber.org/zap"
)

// A container has none of the units of the machine: the modules running
// through them say so, for every role and method.
func TestModulesLeftOutOfAContainer(t *testing.T) {
	resetLoginRateLimit(t)
	services, _ := newTestServices(t, nil)
	services.InContainer = true
	router := NewRouter(zap.NewNop(), services, false, "")
	admin := signIn(t, router, "admin", "admin-password-1")
	for _, route := range []struct{ method, path, body string }{
		{http.MethodGet, "/api/v1/vulnerabilities/summary", ""},
		{http.MethodPost, "/api/v1/vulnerabilities/scans", "{}"},
		{http.MethodPut, "/api/v1/settings/vulnerability-scans", `{"intervalHours":48}`},
		{http.MethodGet, "/api/v1/backups/summary", ""},
		{http.MethodPost, "/api/v1/backups/runs", "{}"},
		{http.MethodGet, "/api/v1/maintenance/tasks", ""},
	} {
		response := call(router, route.method, route.path, route.body, admin)
		if response.Code != http.StatusServiceUnavailable || errorCode(t, response) != "NOT_IN_CONTAINER" {
			t.Errorf("%s %s = %d %s", route.method, route.path, response.Code, response.Body)
		}
	}
	// The session is still asked for first.
	if response := call(router, http.MethodGet, "/api/v1/backups/summary", "", nil); response.Code != http.StatusUnauthorized {
		t.Errorf("without a session = %d", response.Code)
	}
}

func TestSettingsTellTheInstallation(t *testing.T) {
	for want, inContainer := range map[string]bool{"native": false, "container": true} {
		encoded, err := json.Marshal(settingsResponse(usecase.EffectiveSettings{InContainer: inContainer}))
		if err != nil {
			t.Fatal(err)
		}
		var got struct {
			Installation string `json:"installation"`
		}
		if err := json.Unmarshal(encoded, &got); err != nil || got.Installation != want {
			t.Errorf("installation = %q, %v; want %q", got.Installation, err, want)
		}
	}
}
