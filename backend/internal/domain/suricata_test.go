package domain

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"reflect"
	"slices"
	"testing"
	"time"
)

func fileSource(file string) SecuritySource {
	return SecuritySource{Name: "Sonde", Type: SecuritySourceSuricata, Enabled: true,
		Settings: SecuritySourceSettings{Access: SuricataFile, Path: file}}
}

func syslogSource(protocol SyslogProtocol, port int, senders ...string) SecuritySource {
	return SecuritySource{Name: "Pare-feu", Type: SecuritySourceSuricata, Enabled: true,
		Settings: SecuritySourceSettings{Access: SuricataSyslog, Protocol: protocol, Port: port, Senders: senders}}
}

// keyPair returns a self-signed certificate and its key, in PEM.
func keyPair(t *testing.T, expires time.Time) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "monoops"}, NotAfter: expires}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private}))
}

func TestASuricataSourceKeepsOnlyItsOwnSettings(t *testing.T) {
	file := fileSource("/var/log/suricata/eve.json")
	file.Settings.URL, file.Settings.Port, file.Settings.Senders = "http://127.0.0.1", 6514, []string{"192.0.2.1"}
	file.Settings.EventTypes = []SecurityEventKind{EventStats, EventDNS}
	got, err := file.Validate()
	want := SecuritySourceSettings{Access: SuricataFile, Path: "/var/log/suricata/eve.json", EventTypes: []SecurityEventKind{EventDNS, EventStats}}
	if err != nil || !reflect.DeepEqual(got.Settings, want) {
		t.Fatalf("file = (%+v, %v), want %+v", got.Settings, err, want)
	}
	syslog := syslogSource(SyslogTCP, 5514, " 192.0.2.1 ", "192.0.2.1", "198.51.100.77/24", "2001:DB8::1", "::ffff:192.0.2.9")
	syslog.Settings.Path, syslog.Settings.Certificate = "/etc/passwd", "x"
	got, err = syslog.Validate()
	want = SecuritySourceSettings{Access: SuricataSyslog, Protocol: SyslogTCP, Port: 5514,
		Senders: []string{"192.0.2.1", "198.51.100.0/24", "2001:db8::1", "192.0.2.9"}}
	if err != nil || !reflect.DeepEqual(got.Settings, want) {
		t.Fatalf("syslog = (%+v, %v), want %+v", got.Settings, err, want)
	}
}

func TestInvalidSuricataSourcesAreRefused(t *testing.T) {
	crowded := make([]string, MaxSourceSenders+1)
	for i := range crowded {
		crowded[i] = fmt.Sprintf("192.0.2.%d", i+1)
	}
	noAccess := fileSource("/var/log/suricata/eve.json")
	noAccess.Settings.Access = CrowdSecMachine
	unknownType, twice := fileSource("/a/eve.json"), fileSource("/a/eve.json")
	unknownType.Settings.EventTypes = []SecurityEventKind{"fileinfo"}
	twice.Settings.EventTypes = []SecurityEventKind{EventDNS, EventDNS}
	for name, source := range map[string]SecuritySource{
		"an account of CrowdSec": noAccess,
		"relative path":          fileSource("eve.json"),
		"no path":                fileSource(""),
		"the root":               fileSource("/"),
		"parent directory":       fileSource("/var/log/suricata/../../etc/shadow"),
		"trailing slash":         fileSource("/var/log/suricata/"),
		"control character":      fileSource("/var/log/a\nb"),
		"unknown event type":     unknownType,
		"event type twice":       twice,
		"no protocol":            syslogSource("", 5514, "192.0.2.1"),
		"reserved port":          syslogSource(SyslogUDP, 514, "192.0.2.1"),
		"port out of range":      syslogSource(SyslogUDP, 65536, "192.0.2.1"),
		"no sender":              syslogSource(SyslogTCP, 5514),
		"every address":          syslogSource(SyslogTCP, 5514, "0.0.0.0/0"),
		"every IPv6 address":     syslogSource(SyslogTCP, 5514, "::/0"),
		"unspecified sender":     syslogSource(SyslogTCP, 5514, "0.0.0.0"),
		"sender name":            syslogSource(SyslogTCP, 5514, "firewall.example"),
		"zone":                   syslogSource(SyslogTCP, 5514, "fe80::1%eth0"),
		"too many senders":       syslogSource(SyslogTCP, 5514, crowded...),
		"TLS, no certificate":    syslogSource(SyslogTLS, 6514, "192.0.2.1"),
	} {
		if _, err := source.Validate(); !errors.Is(err, ErrInvalidSecuritySource) {
			t.Errorf("%s: %v, want ErrInvalidSecuritySource", name, err)
		}
	}
}

func TestThePrivateKeyBelongsToItsCertificate(t *testing.T) {
	expires := time.Now().Add(time.Hour).UTC().Truncate(time.Second)
	certificate, key := keyPair(t, expires)
	_, otherKey := keyPair(t, expires)
	source := syslogSource(SyslogTLS, 6514, "192.0.2.1")
	source.Settings.Certificate = certificate
	source, err := source.Validate()
	if err != nil {
		t.Fatal(err)
	}
	if err := source.ValidateSecret(key); err != nil {
		t.Errorf("its key = %v", err)
	}
	for _, wrong := range []string{otherKey, "", "password", certificate} {
		if err := source.ValidateSecret(wrong); !errors.Is(err, ErrInvalidSecuritySource) {
			t.Errorf("another secret = %v", err)
		}
	}
	if got := source.CertificateExpiresAt(); got == nil || !got.Equal(expires) {
		t.Errorf("term = %v, want %v", got, expires)
	}
	if !source.NeedsSecret() || syslogSource(SyslogTCP, 5514).NeedsSecret() || fileSource("/a").NeedsSecret() {
		t.Error("only TLS holds a secret")
	}
	if err := fileSource("/a").ValidateSecret("x"); !errors.Is(err, ErrInvalidSecuritySource) {
		t.Errorf("a secret for a file = %v", err)
	}
}

func TestTwoSourcesNeverReadTheSameInput(t *testing.T) {
	file, syslog := fileSource("/a/eve.json"), syslogSource(SyslogTCP, 6514)
	for name, test := range map[string]struct {
		a, b SecuritySource
		want bool
	}{
		"same file":           {file, fileSource("/a/eve.json"), true},
		"other file":          {file, fileSource("/b/eve.json"), false},
		"same TCP port":       {syslog, syslogSource(SyslogTLS, 6514), true},
		"TCP and UDP":         {syslog, syslogSource(SyslogUDP, 6514), false},
		"other port":          {syslog, syslogSource(SyslogTCP, 6515), false},
		"file and syslog":     {file, syslog, false},
		"CrowdSec and a file": {machineSource("http://127.0.0.1:8080"), file, false},
	} {
		if got := test.a.SameTool(test.b); got != test.want || test.b.SameTool(test.a) != test.want {
			t.Errorf("%s = %v, want %v", name, got, test.want)
		}
	}
}

func TestTheEventsOfAnOpenPortAreKnownOnceOneCame(t *testing.T) {
	now := time.Now()
	source := syslogSource(SyslogTCP, 5514)
	source.LastSuccessAt = &now
	if source.EventsKnown() || source.Status() != SourceOK {
		t.Error("an open port that received nothing knows its events")
	}
	source.LastReceivedAt = &now
	if !source.EventsKnown() {
		t.Error("a message came and the events are unknown")
	}
	file := fileSource("/a")
	file.LastSuccessAt = &now
	if !file.EventsKnown() {
		t.Error("a file was read and its events are unknown")
	}
	// The next success forgets neither the last message nor the sensor.
	source.Sensor = &SuricataSensor{Packets: 1}
	if next := source.Succeeded(false, now); next.LastReceivedAt == nil || next.Sensor == nil {
		t.Errorf("state after a success = %+v", next)
	}
}

func TestSuricataSeverity(t *testing.T) {
	number := func(n int) *int { return &n }
	for _, test := range []struct {
		severity *int
		stated   string
		want     SecuritySeverity
	}{
		{number(1), "", SeverityHigh}, {number(2), "", SeverityMedium}, {number(3), "", SeverityLow}, {number(4), "", SeverityInfo},
		{number(255), "", SeverityInfo}, {number(0), "", SeverityNone}, {nil, "", SeverityNone},
		{number(3), "Critical", SeverityCritical}, {nil, "critical", SeverityCritical}, {number(2), "Major", SeverityMedium},
	} {
		if got := SuricataSeverity(test.severity, test.stated); got != test.want {
			t.Errorf("SuricataSeverity(%v, %q) = %s, want %s", test.severity, test.stated, got, test.want)
		}
	}
}

func TestStepsAfterAFailureAreNotChecked(t *testing.T) {
	steps := NewSteps(
		SourceTestStep{Name: SourceStepFile, Status: SourceStepOK},
		SourceTestStep{Name: SourceStepPermission, Error: &SourceError{Code: SourceErrFileDenied}},
		SourceTestStep{Name: SourceStepFormat, Status: SourceStepOK},
	)
	got := []SourceTestStepStatus{steps[0].Status, steps[1].Status, steps[2].Status}
	if !slices.Equal(got, []SourceTestStepStatus{SourceStepOK, SourceStepFailed, SourceStepSkipped}) {
		t.Errorf("steps = %v", got)
	}
}
