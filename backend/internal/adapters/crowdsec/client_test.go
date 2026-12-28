package crowdsec

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"monoops/backend/internal/domain"
	"monoops/backend/internal/ports"

	"github.com/google/uuid"
)

const (
	testLogin  = "monoops"
	testSecret = "correct-horse"
	testKey    = "bouncer-key"
)

var readAt = time.Date(2026, 12, 27, 18, 10, 21, 0, time.UTC)

// fakeLAPI answers like CrowdSec 1.8.3; the lists come from real answers.
type fakeLAPI struct {
	mu        sync.Mutex
	requests  []string
	logins    int
	session   string
	alerts    string
	decisions string
	// answer replaces the usual answer of a path.
	answer map[string]func(http.ResponseWriter, *http.Request)
}

func fixture(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func newLAPI(t *testing.T) *fakeLAPI {
	return &fakeLAPI{
		alerts: fixture(t, "alerts-1.8.3.json"), decisions: fixture(t, "decisions-1.8.3.json"),
		answer: map[string]func(http.ResponseWriter, *http.Request){},
	}
}

func (f *fakeLAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.requests = append(f.requests, r.Method+" "+r.URL.RequestURI())
	if answer, ok := f.answer[r.URL.Path]; ok {
		answer(w, r)
		return
	}
	switch r.URL.Path {
	case "/v1/watchers/login":
		var body struct {
			MachineID string `json:"machine_id"`
			Password  string `json:"password"`
		}
		if json.NewDecoder(r.Body).Decode(&body) != nil || body.MachineID != testLogin || body.Password != testSecret {
			http.Error(w, `{"code":401,"message":"incorrect Username or Password"}`, http.StatusUnauthorized)
			return
		}
		f.logins++
		f.session = fmt.Sprintf("session-%d", f.logins)
		fmt.Fprintf(w, `{"code":200,"expire":%q,"token":%q}`, readAt.Add(time.Hour).Format(time.RFC3339), f.session)
	case "/v1/alerts":
		if r.Header.Get("Authorization") != "Bearer "+f.session || f.session == "" {
			http.Error(w, `{"code":401}`, http.StatusUnauthorized)
			return
		}
		_, _ = io.WriteString(w, f.alerts)
	case "/v1/decisions":
		if r.Header.Get("X-Api-Key") != testKey {
			http.Error(w, `{"message":"access forbidden"}`, http.StatusForbidden)
			return
		}
		_, _ = io.WriteString(w, f.decisions)
	default:
		http.NotFound(w, r)
	}
}

func open(t *testing.T, address string, change func(*domain.SecuritySource)) (ports.CrowdSecSession, *Gateway) {
	t.Helper()
	source := domain.SecuritySource{ID: uuid.New(), Name: "lab", Type: domain.SecuritySourceCrowdSec, Settings: domain.SecuritySourceSettings{
		URL: address, Access: domain.CrowdSecMachine, MachineID: testLogin,
	}}
	secret := testSecret
	if change != nil {
		change(&source)
	}
	if source.Settings.Access == domain.CrowdSecBouncer {
		source.Settings.MachineID, secret = "", testKey
	}
	source, err := source.Validate()
	if err != nil {
		t.Fatalf("Validate: %v", err)
	}
	gateway := New()
	gateway.now = func() time.Time { return readAt }
	opened, err := gateway.Open(source, secret)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(opened.Close)
	return opened, gateway
}

func bouncer(source *domain.SecuritySource) { source.Settings.Access = domain.CrowdSecBouncer }

func sourceError(t *testing.T, err error) domain.SourceError {
	t.Helper()
	var failure *domain.SourceError
	if !errors.As(err, &failure) {
		t.Fatalf("error = %v, want a SourceError", err)
	}
	return *failure
}

func TestAlertsAreReadWithAMachineAccount(t *testing.T) {
	lapi := newLAPI(t)
	server := httptest.NewServer(lapi)
	defer server.Close()
	session, _ := open(t, server.URL, nil)
	events, err := session.Alerts(context.Background(), 100)
	if err != nil {
		t.Fatalf("Alerts: %v", err)
	}
	if len(events) != 5 {
		t.Fatalf("read %d alerts, want 5", len(events))
	}
	manual, bruteForce := events[0], events[3]
	if manual.Title != "test manuel" || manual.Address != "198.51.100.7" || manual.Action != "ban" || manual.EventCount == nil || *manual.EventCount != 1 {
		t.Errorf("manual alert = %+v", manual)
	}
	created := time.Date(2026, 12, 27, 18, 10, 1, 0, time.UTC)
	if bruteForce.Title != "crowdsecurity/ssh-bf" || bruteForce.Address != "203.0.113.45" || bruteForce.Scope != "Ip" ||
		*bruteForce.EventCount != 6 || !bruteForce.OccurredAt.Equal(created) || !bruteForce.StartedAt.Equal(created.Add(-time.Second)) ||
		bruteForce.Key != "2|2026-12-27T18:10:01Z" {
		t.Errorf("brute force alert = %+v", bruteForce)
	}
	// CrowdSec gives no severity: none is made up.
	for _, event := range events {
		if event.Severity != domain.SeverityNone {
			t.Errorf("alert %s has the severity %q", event.Key, event.Severity)
		}
		if !json.Valid([]byte(event.Raw)) || len(event.Raw) > domain.MaxSecurityRawBytes {
			t.Errorf("alert %s: raw JSON of %d bytes, valid %v", event.Key, len(event.Raw), json.Valid([]byte(event.Raw)))
		}
	}
}

func TestDecisionsOfAMachineAccountComeFromTheAlerts(t *testing.T) {
	lapi := newLAPI(t)
	server := httptest.NewServer(lapi)
	defer server.Close()
	session, _ := open(t, server.URL, nil)
	decisions, truncated, err := session.ActiveDecisions(context.Background())
	if err != nil || truncated {
		t.Fatalf("ActiveDecisions = (truncated %v, %v)", truncated, err)
	}
	if len(decisions) != 5 {
		t.Fatalf("read %d decisions, want 5", len(decisions))
	}
	first := decisions[0]
	if first.Origin != "cscli" || first.Type != "ban" || first.Value != "198.51.100.7" || !first.ExpiresAt.Equal(readAt.Add(4*time.Minute+59*time.Second)) ||
		first.StartedAt == nil || !first.StartedAt.Equal(time.Date(2026, 12, 27, 18, 10, 20, 0, time.UTC)) {
		t.Errorf("first decision = %+v", first)
	}
	if !slices.ContainsFunc(lapi.requests, func(r string) bool {
		return strings.Contains(r, "has_active_decision=true") && strings.Contains(r, "include_capi=false")
	}) {
		t.Errorf("requests = %v", lapi.requests)
	}
}

func TestABouncerKeyReadsTheDecisionsOnly(t *testing.T) {
	lapi := newLAPI(t)
	server := httptest.NewServer(lapi)
	defer server.Close()
	session, _ := open(t, server.URL, bouncer)
	decisions, _, err := session.ActiveDecisions(context.Background())
	if err != nil {
		t.Fatalf("ActiveDecisions: %v", err)
	}
	// The fixture also holds a community decision (CAPI) and a list, left
	// out even if the source ignores the filter.
	if len(decisions) != 2 || decisions[0].Value != "203.0.113.99" || decisions[0].StartedAt != nil || decisions[1].Type != "captcha" {
		t.Fatalf("decisions = %+v", decisions)
	}
	lapi.decisions = "null"
	if decisions, _, err = session.ActiveDecisions(context.Background()); err != nil || len(decisions) != 0 {
		t.Fatalf("a null list = (%v, %v), want none", decisions, err)
	}
	test := session.Test(context.Background())
	if !test.OK() || test.Alerts != nil || test.Decisions == nil || *test.Decisions != 0 {
		t.Fatalf("test = %+v, want no number of alerts", test)
	}
}

// TestNothingIsWritten guards the promise of the module: the only request
// that is not a GET is the login.
func TestNothingIsWritten(t *testing.T) {
	lapi := newLAPI(t)
	server := httptest.NewServer(lapi)
	defer server.Close()
	for _, change := range []func(*domain.SecuritySource){nil, bouncer} {
		session, _ := open(t, server.URL, change)
		_, _ = session.Alerts(context.Background(), 10)
		_, _, _ = session.ActiveDecisions(context.Background())
		session.Test(context.Background())
	}
	if len(lapi.requests) < 6 {
		t.Fatalf("only %d requests seen", len(lapi.requests))
	}
	for _, request := range lapi.requests {
		if !strings.HasPrefix(request, "GET /v1/alerts?") && !strings.HasPrefix(request, "GET /v1/decisions?") && request != "POST /v1/watchers/login" {
			t.Errorf("unexpected request %s", request)
		}
	}
}

func TestALostSessionIsOpenedAgainOnce(t *testing.T) {
	lapi := newLAPI(t)
	server := httptest.NewServer(lapi)
	defer server.Close()
	session, _ := open(t, server.URL, nil)
	if _, err := session.Alerts(context.Background(), 10); err != nil {
		t.Fatal(err)
	}
	if _, err := session.Alerts(context.Background(), 10); err != nil || lapi.logins != 1 {
		t.Fatalf("second reading: %v, %d logins, want one session kept", err, lapi.logins)
	}
	lapi.mu.Lock()
	lapi.session = "restarted"
	lapi.mu.Unlock()
	if _, err := session.Alerts(context.Background(), 10); err != nil || lapi.logins != 2 {
		t.Fatalf("after a restart: %v, %d logins, want 2", err, lapi.logins)
	}
	lapi.answer["/v1/alerts"] = func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusUnauthorized) }
	_, err := session.Alerts(context.Background(), 10)
	if failure := sourceError(t, err); failure.Code != domain.SourceErrAuthentication || lapi.logins != 3 {
		t.Fatalf("refused twice = %+v, %d logins, want 3", failure, lapi.logins)
	}
}

func TestASessionIsRenewedBeforeItsTerm(t *testing.T) {
	lapi := newLAPI(t)
	server := httptest.NewServer(lapi)
	defer server.Close()
	opened, _ := open(t, server.URL, nil)
	if _, err := opened.Alerts(context.Background(), 10); err != nil {
		t.Fatal(err)
	}
	opened.(*session).now = func() time.Time { return readAt.Add(56 * time.Minute) }
	if _, err := opened.Alerts(context.Background(), 10); err != nil || lapi.logins != 2 {
		t.Fatalf("near the term: %v, %d logins, want 2", err, lapi.logins)
	}
}

func TestFailuresAreNamed(t *testing.T) {
	status := func(code int) func(http.ResponseWriter, *http.Request) {
		return func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(code) }
	}
	body := func(text string) func(http.ResponseWriter, *http.Request) {
		return func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, text) }
	}
	tests := map[string]struct {
		path   string
		answer func(http.ResponseWriter, *http.Request)
		code   domain.SourceErrorCode
		step   domain.SourceTestStepName
	}{
		"wrong password":          {"/v1/watchers/login", status(401), domain.SourceErrAuthentication, domain.SourceStepAuthentication},
		"machine not validated":   {"/v1/watchers/login", status(403), domain.SourceErrAuthentication, domain.SourceStepAuthentication},
		"another web server":      {"/v1/watchers/login", body("<!doctype html>"), domain.SourceErrInvalidAnswer, domain.SourceStepAddress},
		"no Local API":            {"/v1/watchers/login", status(404), domain.SourceErrHTTPStatus, domain.SourceStepAddress},
		"redirect with a secret":  {"/v1/watchers/login", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/elsewhere", 307) }, domain.SourceErrRedirect, domain.SourceStepAddress},
		"alerts refused":          {"/v1/alerts", status(403), domain.SourceErrForbidden, domain.SourceStepRead},
		"internal error":          {"/v1/alerts", status(500), domain.SourceErrHTTPStatus, domain.SourceStepRead},
		"not a list":              {"/v1/alerts", body(`{"message":"x"}`), domain.SourceErrInvalidAnswer, domain.SourceStepRead},
		"cut answer":              {"/v1/alerts", body(`[{"id":1`), domain.SourceErrInvalidAnswer, domain.SourceStepRead},
		"token with a line break": {"/v1/watchers/login", body(`{"token":"a\r\nX: y"}`), domain.SourceErrInvalidAnswer, domain.SourceStepAddress},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			lapi := newLAPI(t)
			lapi.answer[test.path] = test.answer
			server := httptest.NewServer(lapi)
			defer server.Close()
			session, _ := open(t, server.URL, nil)
			_, _, err := session.ActiveDecisions(context.Background())
			failure := sourceError(t, err)
			if failure.Code != test.code {
				t.Fatalf("error = %+v, want %s", failure, test.code)
			}
			if strings.Contains(err.Error(), "127.0.0.1") || strings.Contains(err.Error(), testSecret) {
				t.Fatalf("the error tells the address or the secret: %v", err)
			}
			for _, step := range session.Test(context.Background()).Steps {
				if step.Status == domain.SourceStepFailed && step.Name != test.step {
					t.Fatalf("failed step = %s, want %s", step.Name, test.step)
				}
			}
			if slices.Contains(lapi.requests, "GET /elsewhere") {
				t.Fatal("the redirect was followed")
			}
		})
	}
}

func TestAnUnknownBouncerKeyIsAnAuthenticationFailure(t *testing.T) {
	server := httptest.NewServer(newLAPI(t))
	defer server.Close()
	opened, _ := open(t, server.URL, bouncer)
	opened.(*session).secret = "unknown"
	test := opened.Test(context.Background())
	if test.OK() || test.Steps[2].Status != domain.SourceStepFailed || test.Steps[2].Error.Status != http.StatusForbidden ||
		test.Steps[3].Status != domain.SourceStepSkipped {
		t.Fatalf("test = %+v", test.Steps)
	}
}

func TestTheConnectionIsRefusedByAddress(t *testing.T) {
	lapi := newLAPI(t)
	server := httptest.NewServer(lapi)
	defer server.Close()
	// The name resolves to 127.0.0.1: only the check made at the connection
	// sees it.
	address := strings.Replace(server.URL, "127.0.0.1", "localhost", 1)
	opened, gateway := open(t, address, nil)
	gateway.allowed = func(a netip.Addr) bool { return !a.Unmap().IsLoopback() }
	_, err := opened.Alerts(context.Background(), 10)
	if failure := sourceError(t, err); failure.Code != domain.SourceErrAddressRefused || len(lapi.requests) != 0 {
		t.Fatalf("error = %+v, %d requests", failure, len(lapi.requests))
	}
	if step := opened.Test(context.Background()).Steps[0]; step.Status != domain.SourceStepFailed {
		t.Fatalf("address step = %+v", step)
	}
}

func TestUnreachableSourcesAreNamed(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed := "http://" + listener.Addr().String()
	_ = listener.Close()
	session, _ := open(t, closed, nil)
	_, err = session.Alerts(context.Background(), 10)
	if failure := sourceError(t, err); failure.Code != domain.SourceErrConnection {
		t.Errorf("closed port = %+v", failure)
	}
	if got := classify(&net.OpError{Op: "dial", Err: &net.DNSError{Err: "no such host", Name: "lapi.invalid", IsNotFound: true}}).Code; got != domain.SourceErrUnknownHost {
		t.Errorf("unknown name = %s", got)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	lapi := newLAPI(t)
	release := make(chan struct{})
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
		lapi.ServeHTTP(w, r)
	}))
	defer slow.Close()
	defer close(release)
	session, _ = open(t, slow.URL, nil)
	_, err = session.Alerts(ctx, 10)
	if failure := sourceError(t, err); failure.Code != domain.SourceErrTimeout {
		t.Errorf("silent source = %+v", failure)
	}
}

func TestTheCertificateIsAlwaysChecked(t *testing.T) {
	server := httptest.NewUnstartedServer(newLAPI(t))
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.StartTLS()
	defer server.Close()
	session, _ := open(t, server.URL, nil)
	test := session.Test(context.Background())
	if test.Steps[0].Status != domain.SourceStepOK || test.Steps[1].Status != domain.SourceStepFailed || test.Steps[1].Error.Code != domain.SourceErrTLS {
		t.Fatalf("unknown authority = %+v", test.Steps)
	}
	authority := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}))
	session, _ = open(t, server.URL, func(source *domain.SecuritySource) { source.Settings.CACertificate = authority })
	if test := session.Test(context.Background()); !test.OK() || test.Steps[1].Status != domain.SourceStepOK || *test.Alerts != 5 {
		t.Fatalf("private authority = %+v", test)
	}
	// The certificate of the test server names 127.0.0.1, not localhost.
	otherName := strings.Replace(server.URL, "127.0.0.1", "localhost", 1)
	session, _ = open(t, otherName, func(source *domain.SecuritySource) { source.Settings.CACertificate = authority })
	if test := session.Test(context.Background()); test.Steps[1].Status != domain.SourceStepFailed || test.Steps[1].Error.Code != domain.SourceErrTLS {
		t.Fatalf("certificate of another name = %+v", test.Steps)
	}
	plain := httptest.NewServer(newLAPI(t))
	defer plain.Close()
	session, _ = open(t, strings.Replace(plain.URL, "http://", "https://", 1), nil)
	_, err := session.Alerts(context.Background(), 10)
	if failure := sourceError(t, err); failure.Code != domain.SourceErrTLS {
		t.Fatalf("https on a plain port = %+v", failure)
	}
}

func TestAnAnswerIsBounded(t *testing.T) {
	reader := &boundedReader{reader: strings.NewReader(strings.Repeat("x", 100)), left: 10}
	data, err := io.ReadAll(reader)
	if len(data) != 10 || !errors.Is(err, errTooLarge) {
		t.Fatalf("read %d bytes, %v", len(data), err)
	}
	if got := answerError(errTooLarge).Code; got != domain.SourceErrInvalidAnswer {
		t.Fatalf("too large = %s", got)
	}
}

func TestHostileAlertsAreCleaned(t *testing.T) {
	events := make([]map[string]any, 40)
	for i := range events {
		events[i] = map[string]any{"timestamp": "2026-12-27", "meta": []map[string]string{
			{"key": "http_path", "value": "/login?token=s3cr3t&user=bob"},
			{"key": "http_user_agent", "value": strings.Repeat("A", 2000)},
			{"key": "session_cookie", "value": "id=s3cr3t"},
		}}
	}
	raw, err := json.Marshal(map[string]any{
		"id": 9, "created_at": "2026-12-27T18:00:00Z", "scenario": "lab/\u202egnp.exe\x1b[31m" + strings.Repeat("é", 200),
		"message": "GET /a?password=s3cr3t HTTP/1.1", "events": events,
		"source":    map[string]string{"scope": "Ip", "value": "203.0.113.9"},
		"decisions": []map[string]any{{"id": 1, "type": "ban", "duration": "1h"}, {"id": 2, "type": "captcha", "duration": "1h"}, {"id": 3, "type": "Ban", "duration": "1h"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	event, ok := toEvent(raw, readAt)
	if !ok {
		t.Fatal("the alert was dropped")
	}
	if strings.ContainsAny(event.Title, "\u202e\x1b") || len(event.Title) > domain.MaxSecurityTitleBytes || !strings.HasSuffix(event.Title, "…") {
		t.Errorf("title = %q", event.Title)
	}
	if event.Action != "ban, captcha" {
		t.Errorf("action = %q", event.Action)
	}
	if strings.Contains(event.Raw, "s3cr3t") || !strings.Contains(event.Raw, "/login?[masqué]") {
		t.Errorf("raw JSON keeps a secret: %s", event.Raw)
	}
	var kept struct {
		Events  []any `json:"events"`
		Omitted int   `json:"events_omitted"`
	}
	if err := json.Unmarshal([]byte(event.Raw), &kept); err != nil || len(event.Raw) > domain.MaxSecurityRawBytes || len(kept.Events)+kept.Omitted != 40 || kept.Omitted < 30 {
		t.Errorf("raw JSON: %d bytes, %d events kept, %d omitted, %v", len(event.Raw), len(kept.Events), kept.Omitted, err)
	}
	for name, broken := range map[string]string{
		"no date": `{"id":1,"scenario":"x"}`, "no name": `{"id":1,"created_at":"2026-12-27T18:00:00Z"}`, "wrong type": `{"id":"1"}`,
	} {
		if _, ok := toEvent(json.RawMessage(broken), readAt); ok {
			t.Errorf("%s: the alert is kept", name)
		}
	}
}

func TestDecisionsOutOfForceAreLeftOut(t *testing.T) {
	valid := decisionAnswer{ID: 1, Type: "ban", Scope: "Ip", Value: "203.0.113.1", Origin: "crowdsec", Duration: "1h"}
	for name, change := range map[string]func(*decisionAnswer){
		"lifted":           func(d *decisionAnswer) { d.Duration = "0s" },
		"expired":          func(d *decisionAnswer) { d.Duration = "-3m2s" },
		"no term":          func(d *decisionAnswer) { d.Duration = "" },
		"simulated":        func(d *decisionAnswer) { d.Simulated = true },
		"community":        func(d *decisionAnswer) { d.Origin = "CAPI" },
		"subscribed list":  func(d *decisionAnswer) { d.Origin = "lists" },
		"without a target": func(d *decisionAnswer) { d.Value = "" },
	} {
		answer := valid
		change(&answer)
		if decision, ok := toDecision(answer, nil, readAt); ok {
			t.Errorf("%s: kept as %+v", name, decision)
		}
	}
	if _, ok := toDecision(valid, nil, readAt); !ok {
		t.Error("a decision in force is left out")
	}
}

func TestASessionNeverPrintsItsSecret(t *testing.T) {
	server := httptest.NewServer(newLAPI(t))
	defer server.Close()
	session, _ := open(t, server.URL, nil)
	if text := fmt.Sprintf("%v %+v %s", session, session, session); strings.Contains(text, testSecret) {
		t.Fatalf("printed as %s", text)
	}
}
