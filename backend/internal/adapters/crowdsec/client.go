// Package crowdsec reads the Local API of CrowdSec: its alerts and the
// decisions in force. It never changes anything there: apart from the login
// of a machine account, every request is a GET on a fixed path. Requests
// follow no redirect and no proxy, are bounded in time and size, and only
// reach the addresses allowed by domain.SourceAddressAllowed.
package crowdsec

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"syscall"
	"time"

	"monoops/backend/internal/domain"
	"monoops/backend/internal/ports"
)

const (
	dialTimeout    = 5 * time.Second
	requestTimeout = 30 * time.Second
	// userAgent has the "name/version" form that CrowdSec expects from a
	// bouncer; the version of MonoOps is not sent.
	userAgent = "monoops/1"
	// maxAnswerBytes bounds one answer: an alert with its events takes a
	// few kilobytes and 5,000 are read at most.
	maxAnswerBytes = 64 << 20
	maxLoginBytes  = 64 << 10
	// sessionMargin renews a session before its term.
	sessionMargin = 5 * time.Minute
	// defaultSession is used when the login gives no readable term; the
	// session of CrowdSec lasts one hour.
	defaultSession = 30 * time.Minute
	// maxActiveAlerts bounds the alerts read for their decisions, and
	// maxDecisions the decisions kept.
	maxActiveAlerts = 5000
	maxDecisions    = 20000
	// decisionOrigins leaves out CAPI and lists, the community blocklists:
	// thousands of addresses that never touched the machine.
	decisionOrigins = "crowdsec,cscli,cscli-import,console,remediation_sync"
)

var errAddressRefused = errors.New("address refused")

var _ ports.CrowdSecGateway = (*Gateway)(nil)

// Gateway opens sessions.
type Gateway struct {
	now     func() time.Time
	allowed func(netip.Addr) bool
}

func New() *Gateway {
	return &Gateway{now: time.Now, allowed: domain.SourceAddressAllowed}
}

type session struct {
	client *http.Client
	base   string
	https  bool
	access domain.CrowdSecAccess
	login  string
	secret string
	now    func() time.Time

	token   string
	expires time.Time
}

func (g *Gateway) Open(source domain.SecuritySource, secret string) (ports.CrowdSecSession, error) {
	settings := source.Settings
	address, err := url.Parse(settings.URL)
	if err != nil {
		return nil, domain.ErrInvalidSecuritySource
	}
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12}
	if settings.CACertificate != "" {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM([]byte(settings.CACertificate)) {
			return nil, domain.ErrInvalidSecuritySource
		}
		tlsConfig.RootCAs = pool
	}
	dialer := &net.Dialer{Timeout: dialTimeout, KeepAlive: 30 * time.Second, Control: g.control}
	return &session{
		client: &http.Client{
			Transport: &http.Transport{
				// No proxy: the address checked is the one of the source.
				Proxy:       nil,
				DialContext: dialer.DialContext, TLSClientConfig: tlsConfig, TLSHandshakeTimeout: dialTimeout,
				MaxIdleConns: 1, MaxConnsPerHost: 1, IdleConnTimeout: 2 * time.Minute, ResponseHeaderTimeout: requestTimeout,
			},
			Timeout: requestTimeout,
			// A redirect could carry the secret to another host: refused.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		base: settings.URL + "/v1", https: address.Scheme == "https",
		access: settings.Access, login: settings.MachineID, secret: secret, now: g.now,
	}, nil
}

// control refuses a connection by its address, once the name is resolved:
// a name that answers another address the second time is caught too.
func (g *Gateway) control(_, address string, _ syscall.RawConn) error {
	target, err := netip.ParseAddrPort(address)
	if err != nil || !g.allowed(target.Addr()) {
		return errAddressRefused
	}
	return nil
}

func (s *session) Close() { s.client.CloseIdleConnections() }

func (s *session) Alerts(ctx context.Context, limit int) ([]domain.SecurityEvent, error) {
	now := s.now().UTC()
	events := []domain.SecurityEvent{}
	err := s.list(ctx, "/alerts", url.Values{"include_capi": {"false"}, "limit": {strconv.Itoa(limit)}}, func(raw json.RawMessage) error {
		if event, ok := toEvent(raw, now); ok {
			events = append(events, event)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return events, nil
}

func (s *session) ActiveDecisions(ctx context.Context) ([]domain.SecurityDecision, bool, error) {
	now := s.now().UTC()
	decisions, alerts := []domain.SecurityDecision{}, 0
	keep := func(answer decisionAnswer, startedAt *time.Time) {
		if decision, ok := toDecision(answer, startedAt, now); ok {
			decisions = append(decisions, decision)
		}
	}
	var err error
	if s.access == domain.CrowdSecBouncer {
		err = s.list(ctx, "/decisions", url.Values{"origins": {decisionOrigins}}, func(raw json.RawMessage) error {
			var answer decisionAnswer
			if err := json.Unmarshal(raw, &answer); err != nil {
				return err
			}
			keep(answer, nil)
			return stopAt(len(decisions) > maxDecisions)
		})
	} else {
		query := url.Values{"include_capi": {"false"}, "has_active_decision": {"true"}, "limit": {strconv.Itoa(maxActiveAlerts)}}
		err = s.list(ctx, "/alerts", query, func(raw json.RawMessage) error {
			var answer struct {
				CreatedAt time.Time        `json:"created_at"`
				Decisions []decisionAnswer `json:"decisions"`
			}
			if err := json.Unmarshal(raw, &answer); err != nil {
				return err
			}
			alerts++
			created := answer.CreatedAt.UTC()
			for _, decision := range answer.Decisions {
				if created.IsZero() {
					keep(decision, nil)
				} else {
					keep(decision, &created)
				}
			}
			return stopAt(len(decisions) > maxDecisions)
		})
	}
	if err != nil {
		return nil, false, err
	}
	truncated := len(decisions) > maxDecisions || alerts >= maxActiveAlerts
	return decisions[:min(len(decisions), maxDecisions)], truncated, nil
}

// Test reads what a collection reads and names the step that failed.
func (s *session) Test(ctx context.Context) domain.SourceTest {
	authenticated := false
	fail := func(err error) domain.SourceTest {
		failure, reached := classify(err), domain.SourceStepRead
		if !authenticated {
			// The address is in question until the source recognizes the
			// account: another web server answers there, for example.
			reached = domain.SourceStepAddress
		}
		return domain.NewSourceTest(s.https, failure, reached)
	}
	if s.access == domain.CrowdSecMachine {
		if err := s.authenticate(ctx); err != nil {
			return fail(err)
		}
		authenticated = true
	}
	decisions, _, err := s.ActiveDecisions(ctx)
	if err != nil {
		return fail(err)
	}
	authenticated = true
	count := len(decisions)
	var alerts *int
	if s.access == domain.CrowdSecMachine {
		events, err := s.Alerts(ctx, testAlertLimit)
		if err != nil {
			return fail(err)
		}
		read := len(events)
		alerts = &read
	}
	test := domain.NewSourceTest(s.https, nil, domain.SourceStepRead)
	test.Alerts, test.Decisions = alerts, &count
	return test
}

// testAlertLimit bounds the alerts read by a test.
const testAlertLimit = 100

// errStop ends the reading of a list on purpose.
var errStop = errors.New("stop")

func stopAt(reached bool) error {
	if reached {
		return errStop
	}
	return nil
}

// list reads a JSON array element by element. An expired or unknown session
// (401) is opened again, once.
func (s *session) list(ctx context.Context, path string, query url.Values, each func(json.RawMessage) error) error {
	if s.access == domain.CrowdSecMachine && (s.token == "" || !s.now().Before(s.expires)) {
		if err := s.authenticate(ctx); err != nil {
			return err
		}
	}
	err := s.readList(ctx, path, query, each)
	var failure *domain.SourceError
	if s.access == domain.CrowdSecMachine && errors.As(err, &failure) && failure.Code == domain.SourceErrAuthentication {
		s.token = ""
		if err := s.authenticate(ctx); err != nil {
			return err
		}
		err = s.readList(ctx, path, query, each)
	}
	return err
}

func (s *session) readList(ctx context.Context, path string, query url.Values, each func(json.RawMessage) error) error {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, s.base+path+"?"+query.Encode(), nil)
	if err != nil {
		return &domain.SourceError{Code: domain.SourceErrConnection}
	}
	if s.access == domain.CrowdSecMachine {
		request.Header.Set("Authorization", "Bearer "+s.token)
	} else {
		request.Header.Set("X-Api-Key", s.secret)
	}
	response, err := s.do(request)
	if err != nil {
		if s.access == domain.CrowdSecBouncer {
			return unauthenticated(err)
		}
		return err
	}
	defer func() { _ = response.Body.Close() }()
	body := &boundedReader{reader: response.Body, left: maxAnswerBytes}
	decoder := json.NewDecoder(body)
	first, err := decoder.Token()
	if err != nil {
		return answerError(err)
	}
	if first == nil {
		return nil // CrowdSec answers null for an empty list of decisions.
	}
	if first != json.Delim('[') {
		return &domain.SourceError{Code: domain.SourceErrInvalidAnswer}
	}
	for decoder.More() {
		var element json.RawMessage
		if err := decoder.Decode(&element); err != nil {
			return answerError(err)
		}
		if err := each(element); errors.Is(err, errStop) {
			return nil
		} else if err != nil {
			return &domain.SourceError{Code: domain.SourceErrInvalidAnswer}
		}
	}
	if _, err := decoder.Token(); err != nil {
		return answerError(err)
	}
	return nil
}

// authenticate opens the session of a machine account: the only request that
// is not a GET.
func (s *session) authenticate(ctx context.Context) error {
	body, err := json.Marshal(map[string]any{"machine_id": s.login, "password": s.secret, "scenarios": []string{}})
	if err != nil {
		return &domain.SourceError{Code: domain.SourceErrAuthentication}
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, s.base+"/watchers/login", bytes.NewReader(body))
	if err != nil {
		return &domain.SourceError{Code: domain.SourceErrConnection}
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := s.do(request)
	if err != nil {
		return unauthenticated(err)
	}
	defer func() { _ = response.Body.Close() }()
	var answer struct {
		Token  string `json:"token"`
		Expire string `json:"expire"`
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, maxLoginBytes))
	if err != nil {
		return answerError(err)
	}
	if json.Unmarshal(data, &answer) != nil || answer.Token == "" || strings.ContainsAny(answer.Token, "\r\n") {
		return &domain.SourceError{Code: domain.SourceErrInvalidAnswer}
	}
	s.token, s.expires = answer.Token, s.now().Add(defaultSession)
	if term, err := time.Parse(time.RFC3339, answer.Expire); err == nil {
		s.expires = term.Add(-sessionMargin)
	}
	return nil
}

// unauthenticated reads a 403 as a refused account: CrowdSec answers it to an
// unknown bouncer key and to a machine that is not validated yet.
func unauthenticated(err error) error {
	var failure *domain.SourceError
	if errors.As(err, &failure) && failure.Code == domain.SourceErrForbidden {
		return &domain.SourceError{Code: domain.SourceErrAuthentication, Status: failure.Status}
	}
	return err
}

// do sends a request; an answer other than 200 is an error.
func (s *session) do(request *http.Request) (*http.Response, error) {
	request.Header.Set("Accept", "application/json")
	request.Header.Set("User-Agent", userAgent)
	response, err := s.client.Do(request)
	if err != nil {
		return nil, classify(err)
	}
	if response.StatusCode == http.StatusOK {
		return response, nil
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, maxLoginBytes))
	_ = response.Body.Close()
	failure := &domain.SourceError{Code: domain.SourceErrHTTPStatus, Status: response.StatusCode}
	switch {
	case response.StatusCode == http.StatusUnauthorized:
		failure.Code = domain.SourceErrAuthentication
	case response.StatusCode == http.StatusForbidden:
		failure.Code = domain.SourceErrForbidden
	case response.StatusCode >= 300 && response.StatusCode < 400:
		failure.Code = domain.SourceErrRedirect
	}
	return nil, failure
}

// boundedReader fails beyond its limit, unlike io.LimitReader which would
// make a cut answer look like a complete one.
type boundedReader struct {
	reader io.Reader
	left   int64
}

var errTooLarge = errors.New("answer too large")

func (b *boundedReader) Read(p []byte) (int, error) {
	if b.left <= 0 {
		return 0, errTooLarge
	}
	n, err := b.reader.Read(p[:min(int64(len(p)), b.left)])
	b.left -= int64(n)
	return n, err
}

// answerError tells a lost connection from an answer that is not the one
// expected or not complete.
func answerError(err error) *domain.SourceError {
	var syntax *json.SyntaxError
	var kind *json.UnmarshalTypeError
	if errors.As(err, &syntax) || errors.As(err, &kind) || errors.Is(err, errTooLarge) ||
		errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return &domain.SourceError{Code: domain.SourceErrInvalidAnswer}
	}
	return classify(err)
}

// classify turns an error into a code: the error itself may hold the
// address and is never returned nor logged.
func classify(err error) *domain.SourceError {
	var failure *domain.SourceError
	var netErr net.Error
	var dns *net.DNSError
	var certificate *tls.CertificateVerificationError
	var record tls.RecordHeaderError
	var alert tls.AlertError
	switch {
	case errors.As(err, &failure):
		return failure
	case errors.Is(err, errAddressRefused):
		return &domain.SourceError{Code: domain.SourceErrAddressRefused}
	case errors.As(err, &dns) && !dns.IsTimeout:
		return &domain.SourceError{Code: domain.SourceErrUnknownHost}
	case errors.As(err, &certificate), errors.As(err, &record), errors.As(err, &alert):
		return &domain.SourceError{Code: domain.SourceErrTLS}
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &netErr) && netErr.Timeout():
		return &domain.SourceError{Code: domain.SourceErrTimeout}
	// crypto/tls and net/http report some handshake failures as plain
	// errors only.
	case strings.Contains(err.Error(), "tls: "), strings.Contains(err.Error(), "server gave HTTP response to HTTPS client"):
		return &domain.SourceError{Code: domain.SourceErrTLS}
	}
	return &domain.SourceError{Code: domain.SourceErrConnection}
}

var _ fmt.Stringer = (*session)(nil)

// String hides the secret and the token of a session printed by mistake.
func (s *session) String() string { return "crowdsec session" }
