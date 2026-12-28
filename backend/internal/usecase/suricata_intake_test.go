package usecase

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"monoops/backend/internal/adapters/suricata"
	"monoops/backend/internal/domain"
	"monoops/backend/internal/ports"

	"github.com/google/uuid"
	"go.uber.org/zap"
)

// fakeSuricata stands for the files and the ports: one input delivers the
// intakes queued.
type fakeSuricata struct {
	mu      sync.Mutex
	intakes []domain.SecurityIntake
	failure *domain.SourceError
	refused error
	syslog  bool
	opened  []string // path or port|position|secret
	tested  []domain.SecuritySource
	closed  int
	calls   int
}

func (f *fakeSuricata) set(change func()) {
	f.mu.Lock()
	defer f.mu.Unlock()
	change()
}

// readings counts the calls of Next; a source goes on reading meanwhile.
func (f *fakeSuricata) readings() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

func (f *fakeSuricata) Open(source domain.SecuritySource, secret string) (ports.SuricataInput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.refused != nil {
		return nil, f.refused
	}
	f.opened = append(f.opened, fmt.Sprintf("%s%d|%s|%s", source.Settings.Path, source.Settings.Port, source.Position, secret))
	return fakeSuricataInput{f}, nil
}

func (f *fakeSuricata) Test(_ context.Context, source domain.SecuritySource, _ string) domain.SourceTest {
	f.tested = append(f.tested, source)
	return domain.SourceTest{Steps: domain.NewSteps(domain.SourceTestStep{Name: domain.SourceStepFile, Status: domain.SourceStepOK})}
}

func (f *fakeSuricata) PathAllowed(path string) bool {
	return strings.HasPrefix(path, "/var/log/suricata/")
}
func (f *fakeSuricata) Directories() []string { return []string{"/var/log/suricata"} }
func (f *fakeSuricata) SyslogEnabled() bool   { return f.syslog }
func (f *fakeSuricata) NewCertificate(name string) (string, string, error) {
	return testCertificate, testKey, nil
}

type fakeSuricataInput struct{ gateway *fakeSuricata }

func (i fakeSuricataInput) Next(ctx context.Context) (domain.SecurityIntake, error) {
	i.gateway.mu.Lock()
	i.gateway.calls++
	failure := i.gateway.failure
	if failure == nil && len(i.gateway.intakes) > 0 {
		intake := i.gateway.intakes[0]
		i.gateway.intakes = i.gateway.intakes[1:]
		i.gateway.mu.Unlock()
		return intake, nil
	}
	i.gateway.mu.Unlock()
	if failure != nil {
		return domain.SecurityIntake{}, failure
	}
	if !pause(ctx, 2*time.Second) {
		return domain.SecurityIntake{}, ctx.Err()
	}
	return domain.SecurityIntake{UpToDate: true}, nil
}

func (i fakeSuricataInput) Close() {
	i.gateway.mu.Lock()
	defer i.gateway.mu.Unlock()
	i.gateway.closed++
}

// testCertificate and testKey are a pair created by this run.
var testCertificate, testKey = func() (string, string) {
	certificate, key, err := suricata.New(suricata.Config{}).NewCertificate("monoops.example")
	if err != nil {
		panic(err)
	}
	return strings.TrimSpace(certificate), key
}()

func fileInput(path string) SecuritySourceInput {
	return SecuritySourceInput{Name: "Sonde", Type: domain.SecuritySourceSuricata, Enabled: true,
		Settings: domain.SecuritySourceSettings{Access: domain.SuricataFile, Path: path}}
}

func syslogInput(protocol domain.SyslogProtocol, port int) SecuritySourceInput {
	return SecuritySourceInput{Name: "Pare-feu", Type: domain.SecuritySourceSuricata, Enabled: true,
		Settings: domain.SecuritySourceSettings{Access: domain.SuricataSyslog, Protocol: protocol, Port: port, Senders: []string{"192.0.2.1"}}}
}

func (f *sourceFixture) networkAlerts(prefix string, count int, severity domain.SecuritySeverity, at time.Time) []domain.SecurityEvent {
	events := make([]domain.SecurityEvent, count)
	for i := range events {
		events[i] = domain.SecurityEvent{Key: fmt.Sprint(prefix, i), Kind: domain.EventAlert, Severity: severity, Title: "ET " + prefix, Category: "Leak",
			Scope: "Ip", Address: fmt.Sprintf("203.0.113.%d", i%3), Protocol: "TCP", OccurredAt: at, ReceivedAt: at}
	}
	return events
}

func TestOnlyWhatTheMachineAllowsIsRead(t *testing.T) {
	f, ctx := newSourceFixture(t), context.Background()
	f.sources.box = nil // no secret, no key needed
	if _, err := f.sources.CreateSource(ctx, sourceAdmin, fileInput("/etc/shadow"), "req"); !errors.Is(err, domain.ErrInvalidSecuritySource) {
		t.Fatalf("a file outside of the directories = %v", err)
	}
	if _, err := f.sources.CreateSource(ctx, sourceAdmin, syslogInput(domain.SyslogTCP, 5514), "req"); !errors.Is(err, domain.ErrSyslogDisabled) {
		t.Fatalf("a port without the permission = %v", err)
	}
	file := f.create(t, fileInput("/var/log/suricata/eve.json"))
	if file.SealedSecret != "" {
		t.Errorf("a file has a secret: %q", file.SealedSecret)
	}
	if _, err := f.sources.CreateSource(ctx, sourceAdmin, fileInput("/var/log/suricata/eve.json"), "req"); !errors.Is(err, domain.ErrSecuritySourceExists) {
		t.Fatalf("the same file twice = %v", err)
	}
	f.eve.syslog = true
	port := f.create(t, syslogInput(domain.SyslogTCP, 5514))
	secret := syslogInput(domain.SyslogTCP, 5515)
	secret.Secret = text("x")
	if _, err := f.sources.CreateSource(ctx, sourceAdmin, secret, "req"); !errors.Is(err, domain.ErrInvalidSecuritySource) {
		t.Fatalf("a secret for a port in clear = %v", err)
	}
	// Closed again in manager.yaml: the source can still be switched off.
	f.eve.syslog = false
	off := syslogInput(domain.SyslogTCP, 5514)
	if _, err := f.sources.UpdateSource(ctx, sourceAdmin, port.ID, off, "req"); !errors.Is(err, domain.ErrSyslogDisabled) {
		t.Fatalf("kept on = %v", err)
	}
	off.Enabled = false
	if _, err := f.sources.UpdateSource(ctx, sourceAdmin, port.ID, off, "req"); err != nil {
		t.Fatalf("switched off = %v", err)
	}
	if _, err := f.sources.UpdateSource(ctx, sourceAdmin, port.ID, sourceInput(text("x")), "req"); !errors.Is(err, domain.ErrInvalidSecuritySource) {
		t.Fatalf("another type = %v", err)
	}
	// The test of a typed source knows which one is changed.
	moved := fileInput("/var/log/suricata/other.json")
	if _, err := f.sources.TestSource(ctx, sourceAdmin, &file.ID, &moved, "req"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.sources.TestSource(ctx, sourceAdmin, nil, &moved, "req"); err != nil {
		t.Fatal(err)
	}
	if f.eve.tested[0].ID != file.ID || f.eve.tested[0].Settings.Path != moved.Settings.Path || f.eve.tested[1].ID != uuid.Nil {
		t.Errorf("tested = %+v", f.eve.tested)
	}
}

func TestTheCertificateOfAReceiver(t *testing.T) {
	f, ctx := newSourceFixture(t), context.Background()
	f.eve.syslog = true
	input := syslogInput(domain.SyslogTLS, 6514)
	if _, err := f.sources.CreateSource(ctx, sourceAdmin, input, "req"); !errors.Is(err, domain.ErrInvalidSecuritySource) {
		t.Fatalf("no certificate = %v", err)
	}
	given := input
	given.Settings.Certificate = testCertificate
	if _, err := f.sources.CreateSource(ctx, sourceAdmin, given, "req"); !errors.Is(err, domain.ErrSourceSecretRequired) {
		t.Fatalf("a certificate without its key = %v", err)
	}
	for _, name := range []string{"not a name", "0.0.0.0", "-a.example", "a..b"} {
		input.CertificateName = name
		if _, err := f.sources.CreateSource(ctx, sourceAdmin, input, "req"); !errors.Is(err, domain.ErrInvalidSecuritySource) {
			t.Errorf("a certificate for %q = %v", name, err)
		}
	}
	input.CertificateName = "monoops.example"
	source := f.create(t, input)
	if source.Settings.Certificate != testCertificate || source.SealedSecret != domain.SecuritySourceAssociatedData(source.ID)+"|"+testKey {
		t.Fatalf("source = %+v", source)
	}
	// Another port keeps the certificate and its key; TCP drops both.
	given.Settings.Port = 6515
	updated, err := f.sources.UpdateSource(ctx, sourceAdmin, source.ID, given, "req")
	if err != nil || updated.SealedSecret != source.SealedSecret {
		t.Fatalf("new port = (%+v, %v)", updated, err)
	}
	if _, err := f.sources.TestSource(ctx, sourceAdmin, &source.ID, &given, "req"); err != nil {
		t.Fatalf("test with the stored key = %v", err)
	}
	updated, err = f.sources.UpdateSource(ctx, sourceAdmin, source.ID, syslogInput(domain.SyslogTCP, 6515), "req")
	if err != nil || updated.SealedSecret != "" || updated.Settings.Certificate != "" {
		t.Fatalf("TCP = (%+v, %v)", updated, err)
	}
}

func TestASuricataSourceIsFollowed(t *testing.T) {
	f := newSourceFixture(t)
	synctest.Test(t, func(t *testing.T) {
		f.sources.now, f.events.now = time.Now, time.Now
		f.sources.reload, f.sources.purge = make(chan struct{}, 1), make(chan struct{}, 1)
		now := time.Now()
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			defer close(done)
			f.sources.Run(ctx)
		}()
		settle := func(delay time.Duration) { time.Sleep(delay); synctest.Wait() }
		current := func(id uuid.UUID) domain.SecuritySource {
			source, err := f.repo.SecuritySource(context.Background(), id)
			if err != nil {
				t.Fatal(err)
			}
			return source
		}
		old := f.networkAlerts("old", 1, domain.SeverityHigh, now.AddDate(0, 0, -31))
		f.eve.intakes = []domain.SecurityIntake{
			{Position: "p1", UpToDate: true},
			{Events: append(f.networkAlerts("a", 400, domain.SeverityHigh, now), old...), Counts: domain.IntakeCounts{Received: 500}, Position: "p2"},
			{Events: f.networkAlerts("a", 400, domain.SeverityHigh, now), Counts: domain.IntakeCounts{Received: 400, Refused: 2}, Position: "p3",
				RefusedFrom: "198.51.100.9", Sensor: &domain.SuricataSensor{ReportedAt: now, Packets: 10}, UpToDate: true},
		}
		source := f.create(t, fileInput("/var/log/suricata/eve.json"))
		settle(time.Second)
		if got := current(source.ID); got.Status() != domain.SourceOK || got.Position != "p2" || got.LastReceivedAt == nil || f.stored(t) != 400 {
			t.Fatalf("after the first intakes = (%+v, %d events), want 400 without the one past the retention", got, f.stored(t))
		}
		// 401 events take two seconds: the third intake waits for them.
		if calls := f.eve.readings(); calls != 2 {
			t.Fatalf("%d readings in a second, want the writing rate respected", calls)
		}
		settle(40 * time.Second)
		got := current(source.ID)
		if got.Position != "p3" || got.Sensor == nil || got.Sensor.Packets != 10 || f.stored(t) != 400 {
			t.Fatalf("after the third intake = (%+v, %d events), want the same alerts once", got, f.stored(t))
		}
		if refused := f.logs.FilterMessage("a security source refused a sender"); refused.Len() != 1 || refused.All()[0].ContextMap()["sender"] != "198.51.100.9" {
			t.Fatalf("log of the refusals = %+v", refused.All())
		}

		// A failure is told once and tried again, more and more rarely.
		f.eve.set(func() { f.eve.failure, f.eve.calls = &domain.SourceError{Code: domain.SourceErrFileDenied}, 0 })
		settle(30 * time.Minute)
		if got = current(source.ID); got.Status() != domain.SourceFailing || got.LastError != domain.SourceErrFileDenied || got.Position != "p3" || got.LastSuccessAt == nil {
			t.Fatalf("failing = %+v", got)
		}
		if calls := f.eve.readings(); calls > 14 || f.logs.FilterMessage("a security source cannot be read").Len() != 1 {
			t.Fatalf("%d readings while failing", calls)
		}
		f.eve.set(func() {
			f.eve.failure = nil
			f.eve.intakes = []domain.SecurityIntake{{Counts: domain.IntakeCounts{Received: 1}, Position: "p4"}}
		})
		settle(6 * time.Minute)
		if got = current(source.ID); got.Status() != domain.SourceOK || got.Position != "p4" {
			t.Fatalf("answers again = %+v", got)
		}

		// Renamed, it goes on; with another file, it starts again.
		input := fileInput("/var/log/suricata/eve.json")
		input.Name = "Autre"
		if _, err := f.sources.UpdateSource(ctx, sourceAdmin, source.ID, input, "req"); err != nil {
			t.Fatal(err)
		}
		settle(time.Second)
		input.Settings.Path = "/var/log/suricata/other.json"
		if _, err := f.sources.UpdateSource(ctx, sourceAdmin, source.ID, input, "req"); err != nil {
			t.Fatal(err)
		}
		if got = current(source.ID); got.Status() != domain.SourcePending || got.Position != "" || got.LastReceivedAt != nil {
			t.Fatalf("another file = %+v", got)
		}
		settle(time.Second)
		cancel()
		<-done
		want := []string{"/var/log/suricata/eve.json0||", "/var/log/suricata/eve.json0|p4|", "/var/log/suricata/other.json0||"}
		if !reflect.DeepEqual(f.eve.opened, want) || f.eve.closed != 3 {
			t.Fatalf("opened %q, closed %d", f.eve.opened, f.eve.closed)
		}
	})
}

func TestASourceRefusedByTheMachineSaysWhy(t *testing.T) {
	f, ctx := newSourceFixture(t), context.Background()
	f.eve.syslog = true
	source := f.create(t, syslogInput(domain.SyslogUDP, 5514))
	f.eve.refused = &domain.SourceError{Code: domain.SourceErrSyslogDisabled}
	f.sources.follow(ctx, source) // returns: only a restart changes the answer
	got, err := f.repo.SecuritySource(ctx, source.ID)
	if err != nil || got.Status() != domain.SourceFailing || got.LastError != domain.SourceErrSyslogDisabled {
		t.Fatalf("source = (%+v, %v)", got, err)
	}
}

func TestTheSuricataOverview(t *testing.T) {
	f, ctx := newSourceFixture(t), context.Background()
	f.eve.syslog = true
	overview, err := f.events.Overview(ctx, "24h")
	if err != nil || overview.Suricata != nil || overview.SeriousCount != 0 || len(overview.Serious) != 0 {
		t.Fatalf("without a source = (%+v, %v)", overview, err)
	}
	source := f.create(t, syslogInput(domain.SyslogTCP, 5514))
	follower := &suricataFollower{usecase: f.sources, source: source, logger: zap.NewNop()}
	take := func(intake domain.SecurityIntake) {
		t.Helper()
		if !follower.store(ctx, intake) {
			t.Fatal("the intake is refused")
		}
		follower.succeed(ctx, intake)
	}
	// The port is open and nothing came: not zero.
	take(domain.SecurityIntake{UpToDate: true})
	page, err := f.events.Suricata(ctx, "24h")
	if err != nil || page.Summary == nil || page.Summary.Alerts != nil || len(page.Timelines) != 0 || page.Sources[0].Status() != domain.SourceOK {
		t.Fatalf("open port = (%+v, %v)", page, err)
	}
	// Traffic without any alert: a true zero.
	record := domain.SecurityEvent{Key: "dns", Kind: domain.EventDNS, Severity: domain.SeverityNone, Title: "example.org A", OccurredAt: f.now, ReceivedAt: f.now}
	take(domain.SecurityIntake{Events: []domain.SecurityEvent{record}, Counts: domain.IntakeCounts{Received: 3, Unreadable: 1}, UpToDate: true})
	if page, err = f.events.Suricata(ctx, "24h"); err != nil || page.Summary.Alerts == nil || page.Summary.Alerts.Total != 0 || page.Summary.LastAlertAt != nil ||
		page.Records[domain.EventDNS] != 1 || len(page.Latest) != 0 || page.Intake[source.ID] != (domain.IntakeCounts{Received: 3, Unreadable: 1}) {
		t.Fatalf("no alert = (%+v, %v)", page, err)
	}
	last := f.now.Add(-time.Minute)
	take(domain.SecurityIntake{Events: append(f.networkAlerts("scan", 4, domain.SeverityHigh, last), f.networkAlerts("info", 7, domain.SeverityInfo, f.now.Add(-2*time.Hour))...),
		Counts: domain.IntakeCounts{Received: 11}, UpToDate: true})
	take(domain.SecurityIntake{Events: f.networkAlerts("worst", 1, domain.SeverityCritical, last), UpToDate: true})
	if overview, err = f.events.Overview(ctx, "24h"); err != nil {
		t.Fatal(err)
	}
	want := domain.SuricataAlertCounts{Total: 12, Recent: 5, Signatures: 3, Categories: 1, Addresses: 3, Protocols: 1,
		Severities: map[domain.SecuritySeverity]int{domain.SeverityCritical: 1, domain.SeverityHigh: 4, domain.SeverityInfo: 7}}
	summary := overview.Suricata
	if summary == nil || !reflect.DeepEqual(*summary.Alerts, want) || summary.Signatures[0].Name != "ET info" || !summary.LastAlertAt.Equal(last) {
		t.Fatalf("summary = %+v, alerts %+v, want %+v", summary, summary.Alerts, want)
	}
	if overview.SeriousCount != 5 || len(overview.Serious) != seriousEvents || overview.CrowdSec != nil {
		t.Errorf("serious = %d, %+v", overview.SeriousCount, overview.Serious)
	}
	for _, event := range overview.Latest {
		if event.Kind != domain.EventAlert {
			t.Errorf("a record of the traffic is among the last events: %+v", event)
		}
	}
	if _, err := f.events.Suricata(ctx, "1y"); !errors.Is(err, domain.ErrInvalidSecurityWindow) {
		t.Errorf("unknown window = %v", err)
	}
	// A record never fires a rule.
	rule := domain.AlertRule{ID: uuid.New(), Name: "x", Type: domain.AlertRuleSecurityEvents, Enabled: true, Severity: domain.AlertWarning,
		Params: domain.AlertRuleParams{MinEvents: 1, WindowMinutes: 60}}
	if _, counts, err := f.events.SecurityAlertStatus(ctx, []domain.AlertRule{rule}, f.now); err != nil || counts[rule.ID] != 5 {
		t.Errorf("counted by a rule = (%v, %v), want the 5 alerts", counts, err)
	}
}
