package domain

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"
)

// Bounds of the security sources (docs/SECURITY_MODULE.md).
const (
	MaxSecuritySources           = 20
	MinSourceIntervalSeconds     = 30
	MaxSourceIntervalSeconds     = 3600
	DefaultSourceIntervalSeconds = 60
	maxSourceNameBytes           = 100
	maxSourceURLBytes            = 300
	maxMachineIDBytes            = 255
	maxSourceSecretBytes         = 512
	maxCACertificateBytes        = 16 << 10
)

var (
	ErrInvalidSecuritySource  = errors.New("security source is invalid")
	ErrSecuritySourceNotFound = errors.New("security source not found")
	ErrTooManySecuritySources = errors.New("too many security sources")
	// ErrSecuritySourceExists: another source already reads this tool, which
	// would count each of its decisions twice.
	ErrSecuritySourceExists = errors.New("another security source reads the same address")
	// ErrPlainHTTPNotConfirmed: the credentials would cross the network in
	// clear and the administrator did not accept it.
	ErrPlainHTTPNotConfirmed = errors.New("plain HTTP outside this machine must be confirmed")
	// ErrSourceTestRunning: one test runs at a time.
	ErrSourceTestRunning = errors.New("a test of a security source is already running")
	// ErrSourceSecretRequired: a new source, or a source whose address or
	// access changed, needs its secret again.
	ErrSourceSecretRequired = errors.New("the secret of the source is required")

	sourcePathPattern = regexp.MustCompile(`^(/[A-Za-z0-9._~-]+)*$`)
	sourceHostPattern = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?$`)
)

// SecuritySourceType is the tool a source reads.
type SecuritySourceType string

const SecuritySourceCrowdSec SecuritySourceType = "crowdsec"

// CrowdSecAccess is the kind of account used on the CrowdSec Local API.
type CrowdSecAccess string

const (
	// CrowdSecMachine reads the alerts and, inside them, their decisions.
	CrowdSecMachine CrowdSecAccess = "machine"
	// CrowdSecBouncer reads the decisions only.
	CrowdSecBouncer CrowdSecAccess = "bouncer"
)

// SecuritySourceSettings holds what is not secret in a source.
type SecuritySourceSettings struct {
	URL    string         `json:"url"`
	Access CrowdSecAccess `json:"access"`
	// MachineID is the login of a machine account.
	MachineID string `json:"machineId,omitempty"`
	// CACertificate is a private authority in PEM; it replaces the ones of
	// the system for this source.
	CACertificate string `json:"caCertificate,omitempty"`
	// AllowPlainHTTP records that the administrator accepted plain HTTP
	// outside this machine.
	AllowPlainHTTP  bool `json:"allowPlainHttp,omitempty"`
	IntervalSeconds int  `json:"intervalSeconds"`
}

// SecuritySource is a configured connection to a security tool.
type SecuritySource struct {
	ID       uuid.UUID
	Name     string
	Type     SecuritySourceType
	Enabled  bool
	Settings SecuritySourceSettings
	// SealedSecret is the password or the API key, sealed by the secrets
	// box with SecuritySourceAssociatedData.
	SealedSecret string
	SecuritySourceState
	CreatedAt time.Time
	UpdatedAt time.Time
}

// SecuritySourceState is the outcome of the last collections.
type SecuritySourceState struct {
	LastSuccessAt *time.Time
	// FailingSince is the first failure since the last success.
	FailingSince    *time.Time
	LastError       SourceErrorCode
	LastErrorStatus int
	// DecisionsTruncated: the source holds more active decisions than what
	// is read at each cycle.
	DecisionsTruncated bool
}

// SecuritySourceStatus is the state of a source shown to the users.
type SecuritySourceStatus string

const (
	SourceDisabled SecuritySourceStatus = "disabled"
	// SourcePending: enabled, no collection ended yet.
	SourcePending SecuritySourceStatus = "pending"
	SourceOK      SecuritySourceStatus = "ok"
	SourceFailing SecuritySourceStatus = "error"
)

// Status derives the state of the source from its last collections.
func (s SecuritySource) Status() SecuritySourceStatus {
	switch {
	case !s.Enabled:
		return SourceDisabled
	case s.FailingSince != nil:
		return SourceFailing
	case s.LastSuccessAt == nil:
		return SourcePending
	}
	return SourceOK
}

// ReadsAlerts reports whether the access of the source gives its alerts.
func (s SecuritySource) ReadsAlerts() bool { return s.Settings.Access == CrowdSecMachine }

// EventsKnown reports whether the events of the source were read at least
// once: before, a number of events would be a false zero.
func (s SecuritySource) EventsKnown() bool { return s.ReadsAlerts() && s.LastSuccessAt != nil }

// Succeeded is the state after a collection that ended well.
func (s SecuritySourceState) Succeeded(truncated bool, now time.Time) SecuritySourceState {
	return SecuritySourceState{LastSuccessAt: &now, DecisionsTruncated: truncated}
}

// Failed is the state after a failed collection: the last success and the
// start of the failure are kept.
func (s SecuritySourceState) Failed(failure *SourceError, now time.Time) SecuritySourceState {
	if s.FailingSince == nil {
		s.FailingSince = &now
	}
	s.LastError, s.LastErrorStatus = failure.Code, failure.Status
	return s
}

// Interval is the time between two collections.
func (s SecuritySource) Interval() time.Duration {
	return time.Duration(s.Settings.IntervalSeconds) * time.Second
}

// SecuritySourceAssociatedData binds a sealed secret to its source.
func SecuritySourceAssociatedData(id uuid.UUID) string { return "security-source:" + id.String() }

func invalidSource(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalidSecuritySource, fmt.Sprintf(format, args...))
}

// Validate checks a source received from a client and returns it in its
// canonical form.
func (s SecuritySource) Validate() (SecuritySource, error) {
	s.Name = strings.TrimSpace(s.Name)
	if !printable(s.Name, maxSourceNameBytes) {
		return s, invalidSource("name must be 1 to %d bytes without control characters", maxSourceNameBytes)
	}
	if s.Type != SecuritySourceCrowdSec {
		return s, invalidSource("type must be crowdsec")
	}
	p := &s.Settings
	address, err := canonicalSourceURL(p.URL)
	if err != nil {
		return s, err
	}
	p.URL = address.String()
	if address.Scheme == "http" && !loopbackHost(address.Hostname()) {
		if !p.AllowPlainHTTP {
			return s, ErrPlainHTTPNotConfirmed
		}
	} else {
		p.AllowPlainHTTP = false
	}
	switch p.Access {
	case CrowdSecMachine:
		if !printable(p.MachineID, maxMachineIDBytes) {
			return s, invalidSource("machineId must be 1 to %d bytes without control characters", maxMachineIDBytes)
		}
	case CrowdSecBouncer:
		if p.MachineID != "" {
			return s, invalidSource("a bouncer key takes no machineId")
		}
	default:
		return s, invalidSource("access must be machine or bouncer")
	}
	if p.IntervalSeconds == 0 {
		p.IntervalSeconds = DefaultSourceIntervalSeconds
	}
	if p.IntervalSeconds < MinSourceIntervalSeconds || p.IntervalSeconds > MaxSourceIntervalSeconds {
		return s, invalidSource("intervalSeconds must be %d to %d", MinSourceIntervalSeconds, MaxSourceIntervalSeconds)
	}
	p.CACertificate = strings.TrimSpace(p.CACertificate)
	if p.CACertificate != "" {
		if address.Scheme != "https" {
			return s, invalidSource("caCertificate needs an https address")
		}
		if len(p.CACertificate) > maxCACertificateBytes || !validCertificates(p.CACertificate) {
			return s, invalidSource("caCertificate must hold PEM certificates only, %d bytes at most", maxCACertificateBytes)
		}
	}
	return s, nil
}

// SameTarget reports whether the secret of s may be sent with the settings
// of other: a stored secret never follows a change of address, account or
// certificate authority.
func (s SecuritySource) SameTarget(other SecuritySource) bool {
	return s.Type == other.Type && s.Settings.URL == other.Settings.URL && s.Settings.Access == other.Settings.Access &&
		s.Settings.MachineID == other.Settings.MachineID && s.Settings.CACertificate == other.Settings.CACertificate
}

// SameTool reports whether both sources read the same instance of a tool,
// whatever the account.
func (s SecuritySource) SameTool(other SecuritySource) bool {
	return s.Type == other.Type && toolAddress(s.Settings.URL) == toolAddress(other.Settings.URL)
}

// toolAddress is a source address with one spelling for this machine.
func toolAddress(address string) string {
	parsed, err := url.Parse(address)
	if err != nil {
		return address
	}
	host, port := strings.ToLower(parsed.Hostname()), parsed.Port()
	if loopbackHost(host) {
		host = "localhost"
	}
	if port == "" {
		port = map[string]string{"http": "80", "https": "443"}[parsed.Scheme]
	}
	return host + ":" + port + parsed.Path
}

// SourceRevision names a configuration of a source: what a collection reads
// is written only while its configuration is still the current one.
type SourceRevision struct {
	ID        uuid.UUID
	UpdatedAt time.Time
}

// Revision names the current configuration of the source.
func (s SecuritySource) Revision() SourceRevision {
	return SourceRevision{ID: s.ID, UpdatedAt: s.UpdatedAt}
}

// ValidateSourceSecret checks a password or an API key.
func ValidateSourceSecret(secret string) error {
	if !printable(secret, maxSourceSecretBytes) {
		return invalidSource("the secret must be 1 to %d bytes without control characters", maxSourceSecretBytes)
	}
	return nil
}

func printable(value string, maxBytes int) bool {
	return value != "" && len(value) <= maxBytes && utf8.ValidString(value) && strings.IndexFunc(value, unicode.IsControl) < 0
}

// canonicalSourceURL accepts an http or https address with an optional port
// and base path; the "/v1" of the Local API is added by MonoOps.
func canonicalSourceURL(value string) (*url.URL, error) {
	value = strings.TrimSpace(value)
	if len(value) > maxSourceURLBytes {
		return nil, invalidSource("url must be at most %d bytes", maxSourceURLBytes)
	}
	parsed, err := url.Parse(value)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" || parsed.Opaque != "" {
		return nil, invalidSource("url must be an http or https address")
	}
	if parsed.User != nil || parsed.RawQuery != "" || parsed.ForceQuery || parsed.Fragment != "" {
		return nil, invalidSource("url must hold neither credentials, query nor fragment")
	}
	host := parsed.Hostname()
	if address, err := netip.ParseAddr(host); err == nil {
		if address.Zone() != "" || !SourceAddressAllowed(address) {
			return nil, invalidSource("url holds an address MonoOps does not connect to")
		}
	} else if !sourceHostPattern.MatchString(host) {
		return nil, invalidSource("url holds an invalid host name")
	}
	if port := parsed.Port(); port != "" {
		if number, err := strconv.Atoi(port); err != nil || number < 1 || number > 65535 {
			return nil, invalidSource("url holds an invalid port")
		}
	} else if strings.HasSuffix(parsed.Host, ":") {
		return nil, invalidSource("url holds an invalid port")
	}
	base := strings.TrimSuffix(strings.TrimRight(parsed.Path, "/"), "/v1")
	if parsed.RawPath != "" || !sourcePathPattern.MatchString(base) || (base != "" && path.Clean(base) != base) {
		return nil, invalidSource("url holds an invalid path")
	}
	return &url.URL{Scheme: parsed.Scheme, Host: strings.ToLower(parsed.Host), Path: base}, nil
}

func loopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	address, err := netip.ParseAddr(host)
	return err == nil && address.Unmap().IsLoopback()
}

func validCertificates(text string) bool {
	rest := []byte(text)
	found := false
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			return found && len(strings.TrimSpace(string(rest))) == 0
		}
		if block.Type != "CERTIFICATE" {
			return false
		}
		if _, err := x509.ParseCertificate(block.Bytes); err != nil {
			return false
		}
		found = true
	}
}

var (
	nat64Prefix = netip.MustParsePrefix("64:ff9b::/96")
	// ec2Metadata is the IPv6 metadata service of a cloud provider, in the
	// private range the sources may otherwise use.
	ec2Metadata = netip.MustParseAddr("fd00:ec2::254")
	thisNetwork = netip.MustParsePrefix("0.0.0.0/8")
	broadcast   = netip.MustParseAddr("255.255.255.255")
)

// SourceAddressAllowed tells whether MonoOps may connect to an address. The
// private ranges are allowed, since a Local API is almost always on the
// local network; link-local addresses, which hold the metadata services of
// the cloud providers, are not. It is checked at the connection, after the
// name is resolved.
func SourceAddressAllowed(address netip.Addr) bool {
	address = address.Unmap().WithZone("")
	if nat64Prefix.Contains(address) {
		embedded := address.As16()
		address = netip.AddrFrom4([4]byte(embedded[12:16]))
	}
	return address.IsValid() && !address.IsUnspecified() && !address.IsMulticast() && !address.IsLinkLocalUnicast() &&
		!thisNetwork.Contains(address) && address != broadcast && address != ec2Metadata
}

// SourceErrorCode tells why a source could not be read; the interface
// turns it into a sentence and a remedy.
type SourceErrorCode string

const (
	SourceErrUnknownHost    SourceErrorCode = "unknown_host"
	SourceErrAddressRefused SourceErrorCode = "address_refused"
	SourceErrConnection     SourceErrorCode = "connection"
	SourceErrTimeout        SourceErrorCode = "timeout"
	SourceErrTLS            SourceErrorCode = "tls"
	SourceErrRedirect       SourceErrorCode = "redirect"
	SourceErrAuthentication SourceErrorCode = "authentication"
	SourceErrForbidden      SourceErrorCode = "forbidden"
	SourceErrHTTPStatus     SourceErrorCode = "http_status"
	SourceErrInvalidAnswer  SourceErrorCode = "invalid_response"
	// SourceErrSecrets: the secrets key is missing or changed.
	SourceErrSecrets SourceErrorCode = "secrets"
)

// SourceError is a failed exchange with a source: a code and the HTTP
// status, never the address, a secret nor the answer.
type SourceError struct {
	Code   SourceErrorCode
	Status int
}

func (e *SourceError) Error() string {
	if e.Status != 0 {
		return fmt.Sprintf("security source failed: %s (HTTP %d)", e.Code, e.Status)
	}
	return "security source failed: " + string(e.Code)
}

// SourceTestStepName is one of the checks of a test, in their order.
type SourceTestStepName string

const (
	SourceStepAddress        SourceTestStepName = "address"
	SourceStepCertificate    SourceTestStepName = "certificate"
	SourceStepAuthentication SourceTestStepName = "authentication"
	SourceStepRead           SourceTestStepName = "read"
)

// SourceTestSteps lists the steps of a test in their order.
var SourceTestSteps = []SourceTestStepName{SourceStepAddress, SourceStepCertificate, SourceStepAuthentication, SourceStepRead}

// SourceTestStepStatus is the outcome of a step.
type SourceTestStepStatus string

const (
	SourceStepOK     SourceTestStepStatus = "ok"
	SourceStepFailed SourceTestStepStatus = "failed"
	// SourceStepSkipped: not reached, or without object (no certificate
	// over plain HTTP).
	SourceStepSkipped SourceTestStepStatus = "skipped"
)

type SourceTestStep struct {
	Name   SourceTestStepName
	Status SourceTestStepStatus
	Error  *SourceError
}

// SourceTest is the outcome of a test: the steps, and what could be read.
// Alerts is nil when the access does not give the alerts.
type SourceTest struct {
	Steps     []SourceTestStep
	Alerts    *int
	Decisions *int
}

// OK reports whether no step failed.
func (t SourceTest) OK() bool {
	for _, step := range t.Steps {
		if step.Status == SourceStepFailed {
			return false
		}
	}
	return len(t.Steps) > 0
}

// sourceStepOf tells which step of a test an error belongs to.
func sourceStepOf(code SourceErrorCode) SourceTestStepName {
	switch code {
	case SourceErrTLS:
		return SourceStepCertificate
	case SourceErrUnknownHost, SourceErrAddressRefused, SourceErrConnection:
		return SourceStepAddress
	case SourceErrAuthentication, SourceErrSecrets:
		return SourceStepAuthentication
	}
	return SourceStepRead
}

// NewSourceTest builds the steps of a test. failure is nil after a success;
// reached is the step under way when it happened, used for the errors that
// may occur at any step.
func NewSourceTest(https bool, failure *SourceError, reached SourceTestStepName) SourceTest {
	failed := SourceTestStepName("")
	if failure != nil {
		failed = sourceStepOf(failure.Code)
		if failed == SourceStepRead {
			failed = reached
		}
	}
	test := SourceTest{}
	stopped := false
	for _, name := range SourceTestSteps {
		step := SourceTestStep{Name: name, Status: SourceStepOK}
		switch {
		case stopped:
			step.Status = SourceStepSkipped
		case name == failed:
			step.Status, step.Error, stopped = SourceStepFailed, failure, true
		case name == SourceStepCertificate && !https:
			step.Status = SourceStepSkipped
		}
		test.Steps = append(test.Steps, step)
	}
	return test
}
