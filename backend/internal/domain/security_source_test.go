package domain

import (
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

func machineSource(address string) SecuritySource {
	return SecuritySource{ID: uuid.New(), Name: "Passerelle", Type: SecuritySourceCrowdSec, Enabled: true,
		Settings: SecuritySourceSettings{URL: address, Access: CrowdSecMachine, MachineID: "monoops"}}
}

func TestASourceIsStoredInItsCanonicalForm(t *testing.T) {
	for given, want := range map[string]string{
		"http://127.0.0.1:8080":              "http://127.0.0.1:8080",
		" http://localhost:8080/ ":           "http://localhost:8080",
		"https://LAPI.example.org/v1/":       "https://lapi.example.org",
		"https://proxy.example.org/crowdsec": "https://proxy.example.org/crowdsec",
		"http://[::1]:8080/v1":               "http://[::1]:8080",
	} {
		source, err := machineSource(given).Validate()
		if err != nil || source.Settings.URL != want || source.Settings.IntervalSeconds != DefaultSourceIntervalSeconds {
			t.Errorf("Validate(%q) = (%q, %v), want %q", given, source.Settings.URL, err, want)
		}
	}
}

func TestInvalidSourcesAreRefused(t *testing.T) {
	for name, change := range map[string]func(*SecuritySource){
		"no name":             func(s *SecuritySource) { s.Name = " " },
		"control character":   func(s *SecuritySource) { s.Name = "a\nb" },
		"unknown type":        func(s *SecuritySource) { s.Type = "wazuh" },
		"no scheme":           func(s *SecuritySource) { s.Settings.URL = "127.0.0.1:8080" },
		"other scheme":        func(s *SecuritySource) { s.Settings.URL = "file:///etc/passwd" },
		"credentials":         func(s *SecuritySource) { s.Settings.URL = "http://user:pass@127.0.0.1" },
		"query":               func(s *SecuritySource) { s.Settings.URL = "http://127.0.0.1/?a=b" },
		"empty query":         func(s *SecuritySource) { s.Settings.URL = "http://127.0.0.1/?" },
		"fragment":            func(s *SecuritySource) { s.Settings.URL = "http://127.0.0.1/#a" },
		"parent path":         func(s *SecuritySource) { s.Settings.URL = "http://127.0.0.1/a/../b" },
		"encoded path":        func(s *SecuritySource) { s.Settings.URL = "http://127.0.0.1/a%2Fb" },
		"no port":             func(s *SecuritySource) { s.Settings.URL = "http://127.0.0.1:" },
		"port out of range":   func(s *SecuritySource) { s.Settings.URL = "http://127.0.0.1:70000" },
		"metadata service":    func(s *SecuritySource) { s.Settings.URL = "http://169.254.169.254" },
		"any address":         func(s *SecuritySource) { s.Settings.URL = "http://0.0.0.0:8080" },
		"no access":           func(s *SecuritySource) { s.Settings.Access = "" },
		"no login":            func(s *SecuritySource) { s.Settings.MachineID = "" },
		"login with a key":    func(s *SecuritySource) { s.Settings.Access = CrowdSecBouncer },
		"too often":           func(s *SecuritySource) { s.Settings.IntervalSeconds = 29 },
		"too rarely":          func(s *SecuritySource) { s.Settings.IntervalSeconds = 3601 },
		"authority over http": func(s *SecuritySource) { s.Settings.CACertificate = "x" },
		"not a certificate": func(s *SecuritySource) {
			s.Settings.URL, s.Settings.CACertificate = "https://127.0.0.1", "-----BEGIN PRIVATE KEY-----\nAA==\n-----END PRIVATE KEY-----"
		},
	} {
		source := machineSource("http://127.0.0.1:8080")
		change(&source)
		if _, err := source.Validate(); !errors.Is(err, ErrInvalidSecuritySource) {
			t.Errorf("%s: %v, want ErrInvalidSecuritySource", name, err)
		}
	}
}

func TestPlainHTTPOutsideTheMachineIsConfirmed(t *testing.T) {
	source := machineSource("http://crowdsec:8080")
	if _, err := source.Validate(); !errors.Is(err, ErrPlainHTTPNotConfirmed) {
		t.Fatalf("not confirmed = %v", err)
	}
	source.Settings.AllowPlainHTTP = true
	if got, err := source.Validate(); err != nil || !got.Settings.AllowPlainHTTP {
		t.Fatalf("confirmed = (%+v, %v)", got.Settings, err)
	}
	// The confirmation is not kept where it has no object.
	source.Settings.URL = "https://crowdsec:8080"
	if got, err := source.Validate(); err != nil || got.Settings.AllowPlainHTTP {
		t.Fatalf("over https = (%+v, %v)", got.Settings, err)
	}
}

func TestASecretFollowsNoChangeOfTarget(t *testing.T) {
	source := machineSource("http://127.0.0.1:8080")
	renamed := source
	renamed.Name, renamed.Settings.IntervalSeconds = "Autre", 120
	if !source.SameTarget(renamed) {
		t.Error("a new name asks for the secret again")
	}
	for name, change := range map[string]func(*SecuritySource){
		"address":   func(s *SecuritySource) { s.Settings.URL = "http://127.0.0.1:8081" },
		"authority": func(s *SecuritySource) { s.Settings.CACertificate = "other" },
		"access":    func(s *SecuritySource) { s.Settings.Access = CrowdSecBouncer },
		"login":     func(s *SecuritySource) { s.Settings.MachineID = "other" },
	} {
		other := source
		change(&other)
		if source.SameTarget(other) {
			t.Errorf("a new %s keeps the secret", name)
		}
	}
}

func TestSourcesOnTheSameTool(t *testing.T) {
	source := machineSource("http://127.0.0.1:8080")
	for address, want := range map[string]bool{
		"http://localhost:8080": true, "http://[::1]:8080": true, "https://127.0.0.1:8080": true,
		"http://127.0.0.1:8081": false, "http://127.0.0.1:8080/lapi": false, "http://203.0.113.4:8080": false,
	} {
		other := machineSource(address)
		other.Settings.Access = CrowdSecBouncer
		if got := source.SameTool(other); got != want {
			t.Errorf("SameTool(%s) = %v, want %v", address, got, want)
		}
	}
	if !machineSource("https://LAPI.example.org").SameTool(machineSource("https://lapi.example.org:443")) {
		t.Error("the default port or the case makes another tool")
	}
}

func TestSourceAddresses(t *testing.T) {
	for address, want := range map[string]bool{
		"127.0.0.1": true, "::1": true, "10.0.0.5": true, "192.168.1.10": true, "fd12::1": true, "203.0.113.4": true,
		"0.0.0.0": false, "0.1.2.3": false, "::": false, "169.254.169.254": false, "::ffff:169.254.169.254": false,
		"64:ff9b::a9fe:a9fe": false, "fe80::1": false, "224.0.0.1": false, "ff02::1": false, "255.255.255.255": false, "fd00:ec2::254": false,
	} {
		if got := SourceAddressAllowed(netip.MustParseAddr(address)); got != want {
			t.Errorf("SourceAddressAllowed(%s) = %v, want %v", address, got, want)
		}
	}
	if SourceAddressAllowed(netip.Addr{}) {
		t.Error("the zero address is allowed")
	}
}

func TestSourceStatus(t *testing.T) {
	now := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
	source := machineSource("http://127.0.0.1:8080")
	if got := source.Status(); got != SourcePending {
		t.Errorf("never read = %s", got)
	}
	source.LastSuccessAt = &now
	if got := source.Status(); got != SourceOK {
		t.Errorf("read = %s", got)
	}
	source.FailingSince = &now
	if got := source.Status(); got != SourceFailing {
		t.Errorf("failing = %s", got)
	}
	source.Enabled = false
	if got := source.Status(); got != SourceDisabled {
		t.Errorf("disabled = %s", got)
	}
}

func TestSourceSecrets(t *testing.T) {
	for _, secret := range []string{"", "a\nb", strings.Repeat("a", 513)} {
		if err := machineSource("http://127.0.0.1:8080").ValidateSecret(secret); !errors.Is(err, ErrInvalidSecuritySource) {
			t.Errorf("a secret of %d bytes = %v", len(secret), err)
		}
	}
	if err := machineSource("http://127.0.0.1:8080").ValidateSecret("s p a c e é"); err != nil {
		t.Errorf("valid secret = %v", err)
	}
}
