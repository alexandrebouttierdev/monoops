package httpdelivery

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"

	"monoops/backend/internal/adapters/sqlite"
	"monoops/backend/internal/domain"
	"monoops/backend/internal/usecase"

	"go.uber.org/zap"
)

type fixedRelease domain.Release

func (f fixedRelease) Latest(context.Context) (domain.Release, error) { return domain.Release(f), nil }

// recordingUpdater stands for the privileged unit: tests replace nothing.
type recordingUpdater struct {
	started []domain.UpdateRequest
	err     error
}

func (*recordingUpdater) Availability(context.Context) domain.UpdaterReason { return "" }

func (r *recordingUpdater) LastRun(context.Context) (*domain.UpdateRun, error) {
	if len(r.started) == 0 {
		return nil, nil
	}
	request := r.started[len(r.started)-1]
	return &domain.UpdateRun{Request: request, From: "3.2.4", State: domain.UpdateRunning, Stage: domain.UpdateDownload, StartedAt: request.RequestedAt}, nil
}

func (r *recordingUpdater) Start(_ context.Context, request domain.UpdateRequest) error {
	if r.err != nil {
		return r.err
	}
	r.started = append(r.started, request)
	return nil
}

type idle struct{}

func (idle) Busy() bool { return false }

func updateRouter(t *testing.T, updater *recordingUpdater, version domain.Version) http.Handler {
	t.Helper()
	services, database := newTestServices(t, nil)
	audit := sqlite.NewAuditRepository(database.Client())
	release := fixedRelease{Version: version, Notes: "<b>notes</b>", URL: "https://github.com/", Assets: []string{
		domain.ReleaseArchive(version, "amd64"), domain.ReleaseChecksums, domain.ReleaseSignature,
	}}
	services.Updates = usecase.NewUpdateUsecase(release, updater, audit, audit, idle{},
		usecase.UpdateConfig{Version: "3.2.4", Arch: "amd64", CheckEnabled: true, InstallEnabled: true}, zap.NewNop())
	return NewRouter(zap.NewNop(), services, false, "")
}

func TestUpdateEndToEnd(t *testing.T) {
	resetLoginRateLimit(t)
	updater := &recordingUpdater{}
	router := updateRouter(t, updater, domain.Version{Major: 4})
	admin := signIn(t, router, "admin", "admin-password-1")

	var status updateDTO
	decodeBody(t, call(router, http.MethodGet, "/api/v1/update", "", admin), &status)
	if status.CurrentVersion != "3.2.4" || status.Latest != nil || status.CheckedAt != nil || !status.CanInstall || status.Run != nil {
		t.Fatalf("before any check = %+v", status)
	}
	if response := call(router, http.MethodPost, "/api/v1/update", `{"version":"4.0.0","confirmation":"4.0.0"}`, admin); response.Code != http.StatusConflict || errorCode(t, response) != "UPDATE_VERSION_CHANGED" {
		t.Fatalf("unknown release = %d %s", response.Code, response.Body)
	}
	decodeBody(t, call(router, http.MethodPost, "/api/v1/update/check", "", admin), &status)
	if status.Latest == nil || status.Latest.Version != "4.0.0" || !status.Latest.Newer || !status.Latest.Major || !status.Latest.Installable || status.CheckedAt == nil {
		t.Fatalf("after the check = %+v", status)
	}
	for body, code := range map[string]string{
		`{}`:                  "VALIDATION_ERROR",
		`{"version":"v4"}`:    "VALIDATION_ERROR",
		`{"version":"4.0.0"}`: "UPDATE_CONFIRMATION_MISMATCH",
		`{"version":"4.0.0","confirmation":"4.0.0","url":"https://example.org"}`: "VALIDATION_ERROR",
	} {
		if response := call(router, http.MethodPost, "/api/v1/update", body, admin); response.Code != http.StatusBadRequest || errorCode(t, response) != code {
			t.Errorf("%s = %d %s, want %s", body, response.Code, response.Body, code)
		}
	}
	if len(updater.started) != 0 {
		t.Fatalf("a refused request started an update: %+v", updater.started)
	}
	if response := call(router, http.MethodPost, "/api/v1/update", `{"version":"4.0.0","confirmation":"4.0.0"}`, admin); response.Code != http.StatusAccepted {
		t.Fatalf("update = %d %s", response.Code, response.Body)
	}
	decodeBody(t, call(router, http.MethodGet, "/api/v1/update", "", admin), &status)
	if status.Run == nil || status.Run.State != "running" || status.Run.Stage != "download" || status.Run.To != "4.0.0" || status.Run.Failure != nil {
		t.Errorf("run = %+v", status.Run)
	}
	if response := call(router, http.MethodPost, "/api/v1/update", `{"version":"4.0.0","confirmation":"4.0.0"}`, admin); response.Code != http.StatusConflict || errorCode(t, response) != "ACTION_IN_PROGRESS" {
		t.Errorf("second update = %d %s", response.Code, response.Body)
	}
	var audit struct {
		Entries []struct {
			Action, Outcome, TargetID, Actor string
		} `json:"entries"`
	}
	decodeBody(t, call(router, http.MethodGet, "/api/v1/audit?action=update", "", admin), &audit)
	if len(audit.Entries) != 1 || audit.Entries[0].Outcome != "requested" || audit.Entries[0].TargetID != "4.0.0" {
		t.Errorf("audit = %+v", audit.Entries)
	}
}

func TestUpdateIsReservedToAdministrators(t *testing.T) {
	resetLoginRateLimit(t)
	updater := &recordingUpdater{}
	router := updateRouter(t, updater, domain.Version{Major: 3, Minor: 3})
	admin := signIn(t, router, "admin", "admin-password-1")
	if response := call(router, http.MethodPost, "/api/v1/users", `{"username":"olivia","displayName":"Olivia","role":"operator","password":"initial-password-1"}`, admin); response.Code != http.StatusCreated {
		t.Fatalf("create = %d %s", response.Code, response.Body)
	}
	operator := signIn(t, router, "olivia", "initial-password-1")
	response := call(router, http.MethodPost, "/api/v1/auth/password", `{"currentPassword":"initial-password-1","newPassword":"olivia-own-password"}`, operator)
	if response.Code != http.StatusOK {
		t.Fatalf("password change = %d %s", response.Code, response.Body)
	}
	operator = signIn(t, router, "olivia", "olivia-own-password")
	if response := call(router, http.MethodGet, "/api/v1/update", "", operator); response.Code != http.StatusOK {
		t.Errorf("an operator reads the version: %d", response.Code)
	}
	for _, path := range []string{"/api/v1/update", "/api/v1/update/check"} {
		if response := call(router, http.MethodPost, path, `{"version":"3.3.0"}`, operator); response.Code != http.StatusForbidden {
			t.Errorf("operator POST %s = %d, want 403", path, response.Code)
		}
		if response := call(router, http.MethodPost, path, `{"version":"3.3.0"}`, nil); response.Code != http.StatusUnauthorized {
			t.Errorf("anonymous POST %s = %d, want 401", path, response.Code)
		}
	}
	if len(updater.started) != 0 {
		t.Errorf("started = %+v", updater.started)
	}
	// No scope opens the update to an API token.
	for _, path := range []string{"/api/v1/update", "/api/v1/update/", "/api/v1/update/check"} {
		if _, known := tokenActionScopeFor(path); known {
			t.Errorf("an API token may POST to %s", path)
		}
	}
}

func TestUpdateRefusedByPolkit(t *testing.T) {
	resetLoginRateLimit(t)
	router := updateRouter(t, &recordingUpdater{err: domain.ErrUpdateNotAllowed}, domain.Version{Major: 3, Minor: 3})
	admin := signIn(t, router, "admin", "admin-password-1")
	call(router, http.MethodPost, "/api/v1/update/check", "", admin)
	if response := call(router, http.MethodPost, "/api/v1/update", `{"version":"3.3.0"}`, admin); response.Code != http.StatusServiceUnavailable || errorCode(t, response) != "UPDATE_REFUSED" {
		t.Errorf("got %d %s", response.Code, response.Body)
	}
}

func TestUpdateWithoutDatabase(t *testing.T) {
	resetLoginRateLimit(t)
	router, _ := newTestRouter(t, nil)
	admin := signIn(t, router, "admin", "admin-password-1")
	if response := call(router, http.MethodGet, "/api/v1/update", "", admin); response.Code != http.StatusServiceUnavailable || errorCode(t, response) != "UPDATES_UNAVAILABLE" {
		t.Errorf("got %d %s", response.Code, response.Body)
	}
}

// monoops-updater reads the detailed health from the machine, even when the
// security policy leaves the loopback out.
func TestDetailedHealthFromTheMachine(t *testing.T) {
	resetLoginRateLimit(t)
	services, _ := newTestServices(t, nil)
	services.Health.WithVersion("3.3.0")
	router := NewRouter(zap.NewNop(), services, false, "")
	admin := signIn(t, router, "admin", "admin-password-1")
	if response := call(router, http.MethodPut, "/api/v1/security/policy", `{"idleTimeoutMinutes":30,"allowedNetworks":["198.51.100.0/24"]}`, admin); response.Code != http.StatusOK {
		t.Fatalf("policy = %d %s", response.Code, response.Body)
	}
	for name, test := range map[string]struct {
		client, server, path string
		want                 int
	}{
		"loopback":             {"127.0.0.1", "127.0.0.1", "/api/v1/health", http.StatusOK},
		"IPv6 loopback":        {"::1", "::1", "/api/v1/health", http.StatusOK},
		"own address":          {"192.0.2.10", "192.0.2.10", "/api/v1/health", http.StatusOK},
		"another machine":      {"192.0.2.11", "192.0.2.10", "/api/v1/health", http.StatusForbidden},
		"loopback, other path": {"127.0.0.1", "127.0.0.1", "/api/v1/auth/session", http.StatusForbidden},
	} {
		t.Run(name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, test.path, nil)
			request.RemoteAddr = netip.AddrPortFrom(netip.MustParseAddr(test.client), 40000).String()
			server := net.TCPAddrFromAddrPort(netip.AddrPortFrom(netip.MustParseAddr(test.server), 8080))
			request = request.WithContext(context.WithValue(request.Context(), http.LocalAddrContextKey, net.Addr(server)))
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			if response.Code != test.want {
				t.Fatalf("got %d %s", response.Code, response.Body)
			}
			if test.want == http.StatusOK {
				var health struct {
					Version string `json:"version"`
				}
				decodeBody(t, response, &health)
				if health.Version != "3.3.0" {
					t.Errorf("version = %q", health.Version)
				}
			}
		})
	}
}
