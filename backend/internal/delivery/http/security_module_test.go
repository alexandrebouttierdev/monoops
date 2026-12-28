package httpdelivery

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"monoops/backend/internal/adapters/crowdsec"
	"monoops/backend/internal/adapters/secretbox"
	"monoops/backend/internal/adapters/sqlite"
	"monoops/backend/internal/adapters/suricata"
	"monoops/backend/internal/domain"
	"monoops/backend/internal/usecase"

	"go.uber.org/zap"
)

const lapiPassword = "a-machine-password"

// newLocalAPI answers like CrowdSec, with the answers captured from a real
// one, the alerts moved to now.
func newLocalAPI(t *testing.T) *httptest.Server {
	t.Helper()
	data, err := os.ReadFile("../../adapters/crowdsec/testdata/alerts-1.8.3.json")
	if err != nil {
		t.Fatal(err)
	}
	alerts := strings.ReplaceAll(string(data), "2026-12-27T18:10:", time.Now().UTC().Add(-5*time.Minute).Format("2006-01-02T15:04:"))
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/v1/watchers/login":
			body, _ := io.ReadAll(r.Body)
			if !strings.Contains(string(body), lapiPassword) {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_, _ = io.WriteString(w, `{"code":200,"token":"t"}`)
		case r.URL.Path == "/v1/alerts" && r.Header.Get("Authorization") == "Bearer t":
			_, _ = io.WriteString(w, alerts)
		default:
			w.WriteHeader(http.StatusUnauthorized)
		}
	}))
	t.Cleanup(server.Close)
	return server
}

func newSecurityRouter(t *testing.T) http.Handler {
	t.Helper()
	return newSecurityRouterWith(t, suricata.New(suricata.Config{HostRoot: "/"}))
}

func newSecurityRouterWith(t *testing.T, eve *suricata.Gateway) http.Handler {
	t.Helper()
	services, database := newTestServices(t, nil)
	box, err := secretbox.New(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	repository, store := sqlite.NewSecuritySourceRepository(database.Client()), sqlite.NewSecurityEventStore(database)
	services.SecuritySources = usecase.NewSecuritySourceUsecase(repository, store, crowdsec.New(), eve, box, sqlite.NewAuditRepository(database.Client()), zap.NewNop())
	services.SecurityEvents = usecase.NewSecurityEventUsecase(repository, store)
	services.Tokens = usecase.NewAPITokenUsecase(sqlite.NewAPITokenRepository(database.Client()), sqlite.NewAuthRepository(database.Client()), zap.NewNop())
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		services.SecuritySources.Run(ctx)
	}()
	t.Cleanup(func() { cancel(); <-done })
	return NewRouter(zap.NewNop(), services, false, "")
}

func sourceBody(address, secret string) string {
	return fmt.Sprintf(`{"name":"Passerelle","type":"crowdsec","enabled":true,"access":"machine",
		"settings":{"url":%q,"machineId":"monoops","intervalSeconds":60}%s}`, address, secret)
}

func withSecret(secret string) string { return fmt.Sprintf(`,"secret":%q`, secret) }

func TestASourceIsTestedCreatedAndRead(t *testing.T) {
	resetLoginRateLimit(t)
	api := newLocalAPI(t)
	router := newSecurityRouter(t)
	admin := signIn(t, router, "admin", "admin-password-1")
	viewer := signInWithRole(t, router, admin, "vera", "viewer")
	operator := signInWithRole(t, router, admin, "otto", "operator")

	// Without a source: nothing, not zero.
	empty := call(router, http.MethodGet, "/api/v1/security/overview", "", viewer).Body.String()
	if !strings.Contains(empty, `"crowdsec":null`) || !strings.Contains(empty, `"suricata":null`) || !strings.Contains(empty, `"seriousEvents":{"count":0,"events":[]}`) || !strings.Contains(empty, `"timelines":[]`) || !strings.Contains(empty, `"sources":[]`) {
		t.Fatalf("overview without a source = %s", empty)
	}

	refused := call(router, http.MethodPost, "/api/v1/security/sources/test", sourceBody(api.URL, withSecret("wrong")), admin)
	if refused.Code != http.StatusOK || !strings.Contains(refused.Body.String(), `"ok":false`) ||
		!strings.Contains(refused.Body.String(), `{"name":"authentication","status":"failed","error":{"code":"authentication","status":401}}`) {
		t.Fatalf("test with a wrong password = %d %s", refused.Code, refused.Body)
	}
	tested := call(router, http.MethodPost, "/api/v1/security/sources/test", sourceBody(api.URL, withSecret(lapiPassword)), admin)
	if !strings.Contains(tested.Body.String(), `"ok":true`) || !strings.Contains(tested.Body.String(), `"alerts":5,"decisions":5`) {
		t.Fatalf("test = %d %s", tested.Code, tested.Body)
	}
	created := call(router, http.MethodPost, "/api/v1/security/sources", sourceBody(api.URL, withSecret(lapiPassword)), admin)
	if created.Code != http.StatusCreated || strings.Contains(created.Body.String(), lapiPassword) || !strings.Contains(created.Body.String(), `"status":"pending"`) {
		t.Fatalf("create = %d %s", created.Code, created.Body)
	}
	var answer struct {
		Source struct {
			ID string `json:"id"`
		} `json:"source"`
	}
	decodeBody(t, created, &answer)
	path := "/api/v1/security/sources/" + answer.Source.ID
	if again := call(router, http.MethodPost, "/api/v1/security/sources", sourceBody(api.URL, withSecret(lapiPassword)), admin); again.Code != http.StatusConflict || !strings.Contains(again.Body.String(), "SOURCE_EXISTS") {
		t.Fatalf("the same LAPI twice = %d %s", again.Code, again.Body)
	}

	deadline := time.Now().Add(10 * time.Second)
	for !strings.Contains(call(router, http.MethodGet, "/api/v1/security/sources", "", admin).Body.String(), `"status":"ok"`) {
		if time.Now().After(deadline) {
			t.Fatal("the source was not read within 10 s")
		}
		time.Sleep(10 * time.Millisecond)
	}
	overview := call(router, http.MethodGet, "/api/v1/security/overview?window=24h", "", viewer).Body.String()
	for _, want := range []string{`"alerts":{"total":5,"recent":5,"addresses":2}`, `"name":"crowdsecurity/ssh-bf"`, `"severity":"none"`, `"total":5`} {
		if !strings.Contains(overview, want) {
			t.Errorf("overview misses %s: %s", want, overview)
		}
	}
	if page := call(router, http.MethodGet, "/api/v1/security/crowdsec?window=7d", "", viewer); page.Code != http.StatusOK || !strings.Contains(page.Body.String(), `"barSeconds":21600`) {
		t.Errorf("crowdsec = %d %s", page.Code, page.Body)
	}

	// The address and the login are for the administrators; no one reads the
	// secret again.
	for name, cookie := range map[string]*http.Cookie{"viewer": viewer, "operator": operator} {
		list := call(router, http.MethodGet, "/api/v1/security/sources", "", cookie).Body.String()
		if strings.Contains(list, api.URL) || strings.Contains(list, `"machineId"`) || !strings.Contains(list, `"settings":null`) {
			t.Errorf("sources of a %s = %s", name, list)
		}
	}
	list := call(router, http.MethodGet, "/api/v1/security/sources", "", admin).Body.String()
	if !strings.Contains(list, api.URL) || strings.Contains(list, lapiPassword) || !strings.Contains(list, `"retentionDays":30`) || !strings.Contains(list, `"secretsAvailable":true`) {
		t.Errorf("sources of an administrator = %s", list)
	}

	var page struct {
		Events []struct {
			ID    string `json:"id"`
			Title string `json:"title"`
		} `json:"events"`
		NextCursor *string `json:"nextCursor"`
	}
	seen, cursor := map[string]bool{}, ""
	for {
		decodeBody(t, call(router, http.MethodGet, "/api/v1/security/events?limit=2&cursor="+cursor, "", viewer), &page)
		for _, event := range page.Events {
			seen[event.ID] = true
		}
		if page.NextCursor == nil {
			break
		}
		cursor = *page.NextCursor
	}
	if len(seen) != 5 {
		t.Fatalf("read %d events page by page, want 5", len(seen))
	}
	event := "/api/v1/security/events/" + page.Events[0].ID
	if body := call(router, http.MethodGet, event, "", viewer).Body.String(); !strings.Contains(body, `"raw":null`) {
		t.Errorf("a viewer reads the logs: %s", body)
	}
	if body := call(router, http.MethodGet, event, "", operator).Body.String(); !strings.Contains(body, `"raw":{`) {
		t.Errorf("an operator does not read the logs: %s", body)
	}
	if body := call(router, http.MethodGet, "/api/v1/security/events?search=manuel&severity=none,low", "", viewer).Body.String(); strings.Count(body, `"title"`) != 1 {
		t.Errorf("search = %s", body)
	}
	decisions := call(router, http.MethodGet, "/api/v1/security/decisions?limit=1", "", viewer).Body.String()
	if !strings.Contains(decisions, `"value":"198.51.100.7"`) || strings.Contains(decisions, `"nextCursor":null`) || !strings.Contains(decisions, `"sourceName":"Passerelle"`) {
		t.Errorf("decisions = %s", decisions)
	}
	if body := call(router, http.MethodGet, "/api/v1/security/decisions?state=ended", "", viewer).Body.String(); !strings.Contains(body, `"decisions":[]`) {
		t.Errorf("ended decisions = %s", body)
	}

	// Another address needs the secret again, with an update as with a test.
	moved := sourceBody("http://127.0.0.2:8080", "")
	for _, request := range []struct{ method, path string }{{http.MethodPut, path}, {http.MethodPost, path + "/test"}} {
		if response := call(router, request.method, request.path, moved, admin); response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), "SOURCE_SECRET_REQUIRED") {
			t.Errorf("%s %s = %d %s", request.method, request.path, response.Code, response.Body)
		}
	}
	if response := call(router, http.MethodPost, path+"/test", "", admin); response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"ok":true`) {
		t.Errorf("test of the stored source = %d %s", response.Code, response.Body)
	}
	if response := call(router, http.MethodDelete, path, "", admin); response.Code != http.StatusOK {
		t.Fatalf("delete = %d %s", response.Code, response.Body)
	}
	if body := call(router, http.MethodGet, "/api/v1/security/events", "", viewer).Body.String(); !strings.Contains(body, `"events":[]`) {
		t.Errorf("events of a deleted source = %s", body)
	}
	audit := call(router, http.MethodGet, "/api/v1/audit?targetType=security_source", "", admin).Body.String()
	if strings.Count(audit, `"targetType":"security_source"`) != 5 || strings.Contains(audit, "127.0.0.1:") {
		t.Errorf("audit = %s", audit)
	}
}

func TestOnlyAnAdministratorChoosesWhereTheManagerConnects(t *testing.T) {
	resetLoginRateLimit(t)
	router := newSecurityRouter(t)
	admin := signIn(t, router, "admin", "admin-password-1")
	operator := signInWithRole(t, router, admin, "otto", "operator")
	id := "00000000-0000-0000-0000-000000000000"
	body := sourceBody("http://127.0.0.1:1", withSecret("x"))
	for _, request := range []struct{ method, path, body string }{
		{http.MethodPost, "/api/v1/security/sources", body}, {http.MethodPost, "/api/v1/security/sources/test", body},
		{http.MethodPut, "/api/v1/security/sources/" + id, body}, {http.MethodDelete, "/api/v1/security/sources/" + id, ""},
		{http.MethodPost, "/api/v1/security/sources/" + id + "/test", ""}, {http.MethodPut, "/api/v1/security/retention", `{"retentionDays":7}`},
	} {
		if response := call(router, request.method, request.path, request.body, operator); response.Code != http.StatusForbidden {
			t.Errorf("operator %s %s = %d, want 403", request.method, request.path, response.Code)
		}
	}
	for name, test := range map[string]struct {
		body string
		code string
	}{
		"metadata service": {sourceBody("http://169.254.169.254", withSecret("x")), "VALIDATION_ERROR"},
		"plain http":       {sourceBody("http://crowdsec:8080", withSecret("x")), "PLAIN_HTTP_NOT_CONFIRMED"},
		"no secret":        {sourceBody("http://127.0.0.1:1", ""), "SOURCE_SECRET_REQUIRED"},
		"unknown field":    {strings.Replace(body, `"enabled":true`, `"enabled":true,"proxy":"x"`, 1), "VALIDATION_ERROR"},
		"no state":         {strings.Replace(body, `"enabled":true,`, "", 1), "VALIDATION_ERROR"},
	} {
		if response := call(router, http.MethodPost, "/api/v1/security/sources", test.body, admin); response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), test.code) {
			t.Errorf("%s = %d %s, want %s", name, response.Code, response.Body, test.code)
		}
	}
	for _, path := range []string{"overview?window=1y", "overview?window=24h&window=7d", "crowdsec?x=1", "events?limit=0", "events?limit=201", "events?severity=urgent",
		"events?from=hier", "events?cursor=x", "events?sourceId=ABC", "events?sourceType=wazuh", "events?kind=fileinfo", "events?kind=dns,dns", "suricata?window=1y", "suricata?x=1", "events?unknown=1", "decisions?state=lifted", "decisions?limit=a", "events/x"} {
		if response := call(router, http.MethodGet, "/api/v1/security/"+path, "", operator); response.Code != http.StatusBadRequest {
			t.Errorf("%s = %d, want 400", path, response.Code)
		}
	}
	if response := call(router, http.MethodPut, "/api/v1/security/retention", `{"retentionDays":7}`, admin); response.Code != http.StatusOK {
		t.Errorf("retention = %d %s", response.Code, response.Body)
	}
	if response := call(router, http.MethodPut, "/api/v1/security/retention", `{"retentionDays":0}`, admin); response.Code != http.StatusBadRequest {
		t.Errorf("no retention = %d", response.Code)
	}
}

func TestATokenReadsTheEventsNotTheSettings(t *testing.T) {
	resetLoginRateLimit(t)
	router := newSecurityRouter(t)
	admin := signIn(t, router, "admin", "admin-password-1")
	if response := call(router, http.MethodPost, "/api/v1/security/sources", sourceBody("http://127.0.0.1:1", withSecret("x")), admin); response.Code != http.StatusCreated {
		t.Fatalf("create = %d %s", response.Code, response.Body)
	}
	token, _ := createToken(t, router, admin, `{"name":"Grafana","scopes":["security:read"]}`)
	if response := callWithToken(router, http.MethodGet, "/api/v1/security/overview", token); response.Code != http.StatusOK {
		t.Fatalf("overview = %d %s", response.Code, response.Body)
	}
	if body := callWithToken(router, http.MethodGet, "/api/v1/security/sources", token).Body.String(); !strings.Contains(body, `"settings":null`) || strings.Contains(body, "127.0.0.1") {
		t.Errorf("a token of an administrator reads the address: %s", body)
	}
	for _, request := range []struct{ method, path string }{
		{http.MethodGet, "/api/v1/security/policy"}, {http.MethodPut, "/api/v1/security/retention"}, {http.MethodPost, "/api/v1/security/sources/test"},
	} {
		if response := callWithToken(router, request.method, request.path, token); response.Code != http.StatusForbidden {
			t.Errorf("%s %s = %d, want 403", request.method, request.path, response.Code)
		}
	}
}

func TestTheSecurityModuleNeedsADatabase(t *testing.T) {
	resetLoginRateLimit(t)
	services, _ := newTestServices(t, nil)
	router := NewRouter(zap.NewNop(), services, false, "")
	admin := signIn(t, router, "admin", "admin-password-1")
	if response := call(router, http.MethodGet, "/api/v1/security/overview", "", admin); response.Code != http.StatusServiceUnavailable {
		t.Fatalf("overview = %d, want 503", response.Code)
	}
	// The policy of the logins, on a neighbouring path, does not depend on it.
	if response := call(router, http.MethodGet, "/api/v1/security/policy", "", admin); response.Code != http.StatusOK {
		t.Fatalf("policy = %d %s", response.Code, response.Body)
	}
	if !domain.RoleAdmin.Can(domain.PermManageSecurity) || domain.RoleOperator.Can(domain.PermManageSecurity) || domain.RoleViewer.Can(domain.PermViewSecurityLogs) {
		t.Fatal("the roles of the module are wrong")
	}
}

func TestSecurityRulesOverHTTP(t *testing.T) {
	resetLoginRateLimit(t)
	router, _ := newNotificationsRouter(t, true)
	admin := signIn(t, router, "admin", "admin-password-1")
	source := "11111111-2222-3333-4444-555555555555"
	body := fmt.Sprintf(`{"name":"SSH","type":"security_events","severity":"warning","enabled":true,
		"params":{"sourceId":%q,"securitySeverity":"high","match":"ssh","minEvents":5,"windowMinutes":10,"forSeconds":0}}`, source)
	response := call(router, http.MethodPost, "/api/v1/alert-rules", body, admin)
	if response.Code != http.StatusCreated || !strings.Contains(response.Body.String(),
		fmt.Sprintf(`"sourceId":%q,"securitySeverity":"high","match":"ssh","minEvents":5,"windowMinutes":10`, source)) {
		t.Fatalf("create = %d %s", response.Code, response.Body)
	}
	if response := call(router, http.MethodPost, "/api/v1/alert-rules", strings.Replace(body, source, "ABC", 1), admin); response.Code != http.StatusBadRequest {
		t.Fatalf("invalid source = %d", response.Code)
	}
}

// waitFor polls a path until the answer holds text.
func waitFor(t *testing.T, router http.Handler, path, text string, cookie *http.Cookie) string {
	t.Helper()
	body := ""
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if body = call(router, http.MethodGet, path, "", cookie).Body.String(); strings.Contains(body, text) {
			return body
		}
	}
	t.Fatalf("%s never holds %s: %s", path, text, body)
	return ""
}

func TestASuricataFileIsTestedCreatedAndRead(t *testing.T) {
	resetLoginRateLimit(t)
	directory := t.TempDir()
	router := newSecurityRouterWith(t, suricata.New(suricata.Config{HostRoot: "/", Directories: []string{directory}}))
	admin := signIn(t, router, "admin", "admin-password-1")
	viewer := signInWithRole(t, router, admin, "vera", "viewer")
	file := filepath.Join(directory, "eve.json")
	body := func(path, more string) string {
		return fmt.Sprintf(`{"name":"Sonde","type":"suricata","enabled":true,"access":"file","settings":{"path":%q,"eventTypes":["http","stats"]}%s}`, path, more)
	}
	missing := call(router, http.MethodPost, "/api/v1/security/sources/test", body(file, ""), admin)
	if missing.Code != http.StatusOK || !strings.Contains(missing.Body.String(), `{"name":"file","status":"failed","error":{"code":"file_missing","status":null}}`) {
		t.Fatalf("test of a missing file = %d %s", missing.Code, missing.Body)
	}
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if tested := call(router, http.MethodPost, "/api/v1/security/sources/test", body(file, ""), admin); !strings.Contains(tested.Body.String(), `"ok":true`) || !strings.Contains(tested.Body.String(), `"lines":0`) {
		t.Fatalf("test = %d %s", tested.Code, tested.Body)
	}
	for name, test := range map[string]struct {
		body, code string
		status     int
	}{
		"outside":     {body("/etc/shadow", ""), "VALIDATION_ERROR", http.StatusBadRequest},
		"with secret": {body(file, `,"secret":"x"`), "VALIDATION_ERROR", http.StatusBadRequest},
		"syslog": {`{"name":"a","type":"suricata","enabled":true,"access":"syslog","settings":{"protocol":"tcp","port":5514,"senders":["192.0.2.1"]}}`,
			"SYSLOG_DISABLED", http.StatusConflict},
	} {
		if response := call(router, http.MethodPost, "/api/v1/security/sources", test.body, admin); response.Code != test.status || !strings.Contains(response.Body.String(), test.code) {
			t.Errorf("%s = %d %s, want %s", name, response.Code, response.Body, test.code)
		}
	}
	created := call(router, http.MethodPost, "/api/v1/security/sources", body(file, ""), admin)
	if created.Code != http.StatusCreated {
		t.Fatalf("create = %d %s", created.Code, created.Body)
	}
	waitFor(t, router, "/api/v1/security/sources", `"status":"ok"`, admin)
	data, err := os.ReadFile("../../adapters/suricata/testdata/eve-7.0.17.json")
	if err != nil {
		t.Fatal(err)
	}
	recent := strings.ReplaceAll(string(data), "2026-12-27T18:11:", time.Now().UTC().Add(-5*time.Minute).Format("2006-01-02T15:04:"))
	if err := os.WriteFile(file, []byte(recent), 0o600); err != nil { // same file, filled
		t.Fatal(err)
	}
	page := waitFor(t, router, "/api/v1/security/suricata?window=24h", `"critical":1`, viewer)
	for _, want := range []string{`"name":"LAB critique","category":"Web Application Attack","severity":"critical"`, `"records":{"http":`, `"unreadable":0`,
		`"addresses":1`, `"protocols":[{"name":"http","count":`, `"lastAlertAt":"`} {
		if !strings.Contains(page, want) {
			t.Errorf("the page misses %s: %s", want, page)
		}
	}
	overview := call(router, http.MethodGet, "/api/v1/security/overview", "", viewer).Body.String()
	for _, want := range []string{`"suricata":{"alerts":{"total":`, `"seriousEvents":{"count":2,`, `"crowdsec":null`, `"targetAddress":"192.0.2.10","targetPort":8080`} {
		if !strings.Contains(overview, want) {
			t.Errorf("the overview misses %s: %s", want, overview)
		}
	}
	waitFor(t, router, "/api/v1/security/sources", `"packets":51,"dropped":0`, viewer)
	if list := call(router, http.MethodGet, "/api/v1/security/sources", "", viewer).Body.String(); strings.Contains(list, directory) || !strings.Contains(list, `"eveDirectories":[]`) {
		t.Errorf("a viewer reads the paths of the machine: %s", list)
	}
	if list := call(router, http.MethodGet, "/api/v1/security/sources", "", admin).Body.String(); !strings.Contains(list, `"eveDirectories":["`+directory+`"]`) || !strings.Contains(list, `"syslogEnabled":false`) {
		t.Errorf("sources of an administrator = %s", list)
	}
	events := call(router, http.MethodGet, "/api/v1/security/events?kind=http", "", viewer).Body.String()
	if !strings.Contains(events, `"kind":"http"`) || strings.Contains(events, `"kind":"alert"`) {
		t.Errorf("records = %s", events)
	}
}

func TestASyslogReceiverIsCreatedWithItsCertificate(t *testing.T) {
	resetLoginRateLimit(t)
	router := newSecurityRouterWith(t, suricata.New(suricata.Config{HostRoot: "/", Syslog: true}))
	admin := signIn(t, router, "admin", "admin-password-1")
	listener, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	_ = listener.Close()
	body := func(certificate string) string {
		return fmt.Sprintf(`{"name":"Pare-feu","type":"suricata","enabled":true,"access":"syslog",
			"settings":{"protocol":"tls","port":%d,"senders":["127.0.0.1"]}%s}`, port, certificate)
	}
	if response := call(router, http.MethodPost, "/api/v1/security/sources", body(""), admin); response.Code != http.StatusBadRequest {
		t.Fatalf("no certificate = %d %s", response.Code, response.Body)
	}
	tested := call(router, http.MethodPost, "/api/v1/security/sources/test", body(`,"certificateName":"127.0.0.1"`), admin).Body.String()
	if !strings.Contains(tested, `"ok":true`) || !strings.Contains(tested, `{"name":"message","status":"waiting","error":null}`) || !strings.Contains(tested, `"certificateExpiresAt":"`) {
		t.Fatalf("test = %s", tested)
	}
	created := call(router, http.MethodPost, "/api/v1/security/sources", body(`,"certificateName":"127.0.0.1"`), admin)
	var answer struct {
		Source struct {
			ID       string `json:"id"`
			Protocol string `json:"protocol"`
			Settings struct {
				Certificate string `json:"certificate"`
			} `json:"settings"`
		} `json:"source"`
	}
	if created.Code != http.StatusCreated || strings.Contains(created.Body.String(), "PRIVATE KEY") {
		t.Fatalf("create = %d %s", created.Code, created.Body)
	}
	decodeBody(t, created, &answer)
	trusted := x509.NewCertPool()
	if !trusted.AppendCertsFromPEM([]byte(answer.Source.Settings.Certificate)) || answer.Source.Protocol != "tls" {
		t.Fatalf("source = %+v", answer.Source)
	}
	waitFor(t, router, "/api/v1/security/sources", `"status":"ok"`, admin)
	page := call(router, http.MethodGet, "/api/v1/security/suricata", "", admin).Body.String()
	if !strings.Contains(page, `"summary":{"alerts":null`) || !strings.Contains(page, `"timelines":[]`) {
		t.Errorf("nothing received is shown as zero: %s", page)
	}
	connection, err := tls.Dial("tcp", "127.0.0.1:"+strconv.Itoa(port), &tls.Config{RootCAs: trusted})
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	stamp := time.Now().UTC().Format("2006-01-02T15:04:05.000000-0700")
	if _, err := io.WriteString(connection, `<13>1 - fw suricata - - - {"timestamp":"`+stamp+`","event_type":"alert","alert":{"signature":"ET SCAN","severity":2}}`+"\n"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, router, "/api/v1/security/suricata", `"name":"ET SCAN"`, admin)
	list := call(router, http.MethodGet, "/api/v1/security/sources", "", admin).Body.String()
	if strings.Contains(list, "PRIVATE KEY") || !strings.Contains(list, `"senders":["127.0.0.1"]`) {
		t.Errorf("sources = %s", list)
	}
	path := "/api/v1/security/sources/" + answer.Source.ID
	if test := call(router, http.MethodPost, path+"/test", "", admin).Body.String(); !strings.Contains(test, `{"name":"port","status":"ok","error":null}`) || !strings.Contains(test, `{"name":"message","status":"ok","error":null}`) {
		t.Errorf("test of the open port = %s", test)
	}
}
