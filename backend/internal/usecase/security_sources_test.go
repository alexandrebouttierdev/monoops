package usecase

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"monoops/backend/internal/adapters/sqlite"
	"monoops/backend/internal/domain"
	"monoops/backend/internal/ports"

	"github.com/google/uuid"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
)

var (
	sourceBase  = time.Date(2026, 12, 27, 10, 42, 0, 0, time.UTC)
	sourceAdmin = domain.User{ID: uuid.New(), Username: "admin", Role: domain.RoleAdmin}
)

// fakeCrowdSec stands for the Local APIs: every session reads the same
// alerts, newest first, and decisions.
type fakeCrowdSec struct {
	mu        sync.Mutex
	alerts    []domain.SecurityEvent
	decisions []domain.SecurityDecision
	truncated bool
	failure   *domain.SourceError
	// failFrom refuses the readings of at least this many alerts.
	failFrom int
	limits   []int
	cycles   int
	opened   []string // address|secret
	closed   int
	// block holds the tests until it is closed.
	block chan struct{}
}

type fakeCrowdSecSession struct{ api *fakeCrowdSec }

func (f *fakeCrowdSec) Open(source domain.SecuritySource, secret string) (ports.CrowdSecSession, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.opened = append(f.opened, source.Settings.URL+"|"+secret)
	return fakeCrowdSecSession{f}, nil
}

func (s fakeCrowdSecSession) Alerts(_ context.Context, limit int) ([]domain.SecurityEvent, error) {
	s.api.mu.Lock()
	defer s.api.mu.Unlock()
	s.api.limits = append(s.api.limits, limit)
	if s.api.failure != nil {
		return nil, s.api.failure
	}
	if s.api.failFrom > 0 && limit >= s.api.failFrom {
		return nil, &domain.SourceError{Code: domain.SourceErrTimeout}
	}
	return slices.Clone(s.api.alerts[:min(limit, len(s.api.alerts))]), nil
}

func (s fakeCrowdSecSession) ActiveDecisions(context.Context) ([]domain.SecurityDecision, bool, error) {
	s.api.mu.Lock()
	defer s.api.mu.Unlock()
	s.api.cycles++
	if s.api.failure != nil {
		return nil, false, s.api.failure
	}
	return slices.Clone(s.api.decisions), s.api.truncated, nil
}

func (s fakeCrowdSecSession) Test(ctx context.Context) domain.SourceTest {
	if s.api.block != nil {
		<-s.api.block
	}
	if _, bounded := ctx.Deadline(); !bounded {
		panic("a test without a time limit")
	}
	return domain.NewSourceTest(false, s.api.failure, domain.SourceStepRead)
}

func (s fakeCrowdSecSession) Close() {
	s.api.mu.Lock()
	defer s.api.mu.Unlock()
	s.api.closed++
}

func (f *fakeCrowdSec) set(change func()) {
	f.mu.Lock()
	defer f.mu.Unlock()
	change()
}

type sourceFixture struct {
	sources *SecuritySourceUsecase
	events  *SecurityEventUsecase
	repo    *sqlite.SecuritySourceRepository
	store   *sqlite.SecurityEventStore
	audits  *sqlite.AuditRepository
	api     *fakeCrowdSec
	eve     *fakeSuricata
	logs    *observer.ObservedLogs
	now     time.Time
}

func newSourceFixture(t *testing.T) *sourceFixture {
	t.Helper()
	database, err := sqlite.Open(context.Background(), filepath.Join(t.TempDir(), "monoops.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("close the database: %v", err)
		}
	})
	core, logs := observer.New(zap.DebugLevel)
	f := &sourceFixture{
		repo: sqlite.NewSecuritySourceRepository(database.Client()), store: sqlite.NewSecurityEventStore(database),
		audits: sqlite.NewAuditRepository(database.Client()), api: &fakeCrowdSec{}, eve: &fakeSuricata{}, logs: logs, now: sourceBase,
	}
	f.sources = NewSecuritySourceUsecase(f.repo, f.store, f.api, f.eve, fakeBox{}, f.audits, zap.New(core))
	f.events = NewSecurityEventUsecase(f.repo, f.store)
	f.sources.now = func() time.Time { return f.now }
	f.events.now = f.sources.now
	return f
}

func sourceInput(secret *string) SecuritySourceInput {
	return SecuritySourceInput{Name: "Passerelle", Type: domain.SecuritySourceCrowdSec, Enabled: true, Secret: secret,
		Settings: domain.SecuritySourceSettings{URL: "http://127.0.0.1:8080", Access: domain.CrowdSecMachine, MachineID: "monoops"}}
}

func text(value string) *string { return &value }

func (f *sourceFixture) create(t *testing.T, input SecuritySourceInput) domain.SecuritySource {
	t.Helper()
	source, err := f.sources.CreateSource(context.Background(), sourceAdmin, input, "req")
	if err != nil {
		t.Fatalf("CreateSource: %v", err)
	}
	return source
}

// alerts returns count alerts, newest first, one a minute.
func (f *sourceFixture) alerts(count int) []domain.SecurityEvent {
	events := make([]domain.SecurityEvent, count)
	for i := range events {
		at := f.now.Add(-time.Duration(i) * time.Minute)
		events[i] = domain.SecurityEvent{Key: fmt.Sprint(count - i), Severity: domain.SeverityNone, Title: "crowdsecurity/ssh-bf",
			Scope: "Ip", Address: fmt.Sprintf("203.0.113.%d", i%250), OccurredAt: at, ReceivedAt: f.now, Raw: "{}"}
	}
	return events
}

func (f *sourceFixture) collector(source domain.SecuritySource) *sourceCollector {
	return &sourceCollector{usecase: f.sources, source: source, session: fakeCrowdSecSession{f.api}}
}

func (f *sourceFixture) stored(t *testing.T) int {
	t.Helper()
	count, err := f.store.CountSecurityEvents(context.Background(), domain.SecurityEventFilter{})
	if err != nil {
		t.Fatal(err)
	}
	return count
}

func TestASourceSecretIsSealedAndNeverFollowsAnotherTarget(t *testing.T) {
	f, ctx := newSourceFixture(t), context.Background()
	if _, err := f.sources.CreateSource(ctx, sourceAdmin, sourceInput(nil), "req"); !errors.Is(err, domain.ErrSourceSecretRequired) {
		t.Fatalf("a source without a secret = %v", err)
	}
	source := f.create(t, sourceInput(text("pa55")))
	if source.SealedSecret != domain.SecuritySourceAssociatedData(source.ID)+"|pa55" {
		t.Fatalf("sealed secret = %q, want it bound to the source", source.SealedSecret)
	}
	renamed := sourceInput(nil)
	renamed.Name = "Routeur"
	f.now = f.now.Add(time.Second)
	updated, err := f.sources.UpdateSource(ctx, sourceAdmin, source.ID, renamed, "req")
	if err != nil || updated.SealedSecret != source.SealedSecret || updated.Name != "Routeur" {
		t.Fatalf("rename = (%+v, %v)", updated, err)
	}
	moved := sourceInput(nil)
	moved.Settings.URL = "http://127.0.0.2:8080"
	if _, err := f.sources.UpdateSource(ctx, sourceAdmin, source.ID, moved, "req"); !errors.Is(err, domain.ErrSourceSecretRequired) {
		t.Fatalf("a new address without its secret = %v", err)
	}
	if _, err := f.sources.TestSource(ctx, sourceAdmin, &source.ID, &moved, "req"); !errors.Is(err, domain.ErrSourceSecretRequired) || len(f.api.opened) != 0 {
		t.Fatalf("test of a new address = %v, opened %v", err, f.api.opened)
	}
	moved.Secret = text("other")
	if _, err := f.sources.UpdateSource(ctx, sourceAdmin, source.ID, moved, "req"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.sources.UpdateSource(ctx, sourceAdmin, uuid.New(), moved, "req"); !errors.Is(err, domain.ErrSecuritySourceNotFound) {
		t.Fatalf("unknown source = %v", err)
	}
	f.sources.box = nil
	if _, err := f.sources.CreateSource(ctx, sourceAdmin, sourceInput(text("x")), "req"); !errors.Is(err, domain.ErrSecretsUnavailable) {
		t.Fatalf("without a secrets key = %v", err)
	}
}

func TestAToolIsReadOnce(t *testing.T) {
	ctx, f := context.Background(), newSourceFixture(t)
	source := f.create(t, sourceInput(text("pa55")))
	key := sourceInput(text("key"))
	key.Settings.URL, key.Settings.Access, key.Settings.MachineID = "http://localhost:8080", domain.CrowdSecBouncer, ""
	if _, err := f.sources.CreateSource(ctx, sourceAdmin, key, "req"); !errors.Is(err, domain.ErrSecuritySourceExists) {
		t.Fatalf("a second source on the same LAPI = %v", err)
	}
	key.Settings.URL = "http://127.0.0.1:8081"
	other := f.create(t, key)
	key.Settings.URL = "http://127.0.0.1:8080"
	if _, err := f.sources.UpdateSource(ctx, sourceAdmin, other.ID, key, "req"); !errors.Is(err, domain.ErrSecuritySourceExists) {
		t.Fatalf("a source moved to the same LAPI = %v", err)
	}
	if _, err := f.sources.UpdateSource(ctx, sourceAdmin, source.ID, key, "req"); err != nil {
		t.Fatalf("a source changes its own access: %v", err)
	}
}

func TestSourceTestsAreAuditedAndRunOneAtATime(t *testing.T) {
	f, ctx := newSourceFixture(t), context.Background()
	source := f.create(t, sourceInput(text("pa55")))
	if test, err := f.sources.TestSource(ctx, sourceAdmin, &source.ID, nil, "req"); err != nil || !test.OK() {
		t.Fatalf("stored source = (%+v, %v)", test, err)
	}
	f.api.failure = &domain.SourceError{Code: domain.SourceErrAuthentication, Status: 401}
	typed := sourceInput(text("wrong"))
	if test, err := f.sources.TestSource(ctx, sourceAdmin, nil, &typed, "req"); err != nil || test.OK() {
		t.Fatalf("typed source = (%+v, %v), want a failed step and no error", test, err)
	}
	if want := []string{"http://127.0.0.1:8080|pa55", "http://127.0.0.1:8080|wrong"}; !slices.Equal(f.api.opened, want) || f.api.closed != 2 {
		t.Fatalf("opened %v, closed %d", f.api.opened, f.api.closed)
	}
	records, err := f.audits.ListAudit(ctx, domain.AuditFilter{Limit: 10})
	if err != nil || len(records) != 3 || records[0].TargetID != auditNewSource || records[0].Outcome != domain.AuditFailure || records[1].Outcome != domain.AuditSuccess {
		t.Fatalf("audit = (%+v, %v)", records, err)
	}
	f.api.block = make(chan struct{})
	started := make(chan error)
	go func() {
		_, err := f.sources.TestSource(ctx, sourceAdmin, &source.ID, nil, "req")
		started <- err
	}()
	for f.sources.testing.TryLock() {
		f.sources.testing.Unlock()
		time.Sleep(time.Millisecond)
	}
	if _, err := f.sources.TestSource(ctx, sourceAdmin, &source.ID, nil, "req"); !errors.Is(err, domain.ErrSourceTestRunning) {
		t.Errorf("second test = %v, want ErrSourceTestRunning", err)
	}
	close(f.api.block)
	if err := <-started; err != nil {
		t.Error(err)
	}
}

func TestACollectionReadsFurtherUntilAKnownAlert(t *testing.T) {
	f, ctx := newSourceFixture(t), context.Background()
	source := f.create(t, sourceInput(text("pa55")))
	f.api.alerts = f.alerts(1500)
	collector := f.collector(source)
	if _, err := collector.collect(ctx); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(f.api.limits, []int{100, 1000, 5000}) || f.stored(t) != 1500 {
		t.Fatalf("first reading = %v, %d stored", f.api.limits, f.stored(t))
	}
	f.api.limits = nil
	if _, err := collector.collect(ctx); err != nil || !slices.Equal(f.api.limits, []int{100}) {
		t.Fatalf("second reading = (%v, %v), want 100 only", f.api.limits, err)
	}
	// After a restart nothing is in memory, the store tells.
	f.api.limits, collector = nil, f.collector(source)
	if _, err := collector.collect(ctx); err != nil || !slices.Equal(f.api.limits, []int{100}) || f.stored(t) != 1500 {
		t.Fatalf("after a restart = (%v, %v)", f.api.limits, err)
	}
}

// 300 alerts came during a stop, and the wider reading fails: nothing is
// written, so that the next cycle still sees the hole.
func TestAnInterruptedCatchUpLeavesNoHole(t *testing.T) {
	f, ctx := newSourceFixture(t), context.Background()
	source := f.create(t, sourceInput(text("pa55")))
	all := f.alerts(400)
	f.api.alerts = all[300:]
	if _, err := f.collector(source).collect(ctx); err != nil || f.stored(t) != 100 {
		t.Fatalf("before the stop: %d stored, %v", f.stored(t), err)
	}
	f.api.alerts, f.api.failFrom = all, 1000
	collector := f.collector(source)
	if _, err := collector.collect(ctx); err == nil || f.stored(t) != 100 {
		t.Fatalf("interrupted: %d stored, %v", f.stored(t), err)
	}
	f.api.failFrom = 0
	if _, err := collector.collect(ctx); err != nil || f.stored(t) != 400 {
		t.Fatalf("next cycle: %d stored, %v, want 400", f.stored(t), err)
	}
}

func TestAlertsPastTheRetentionAreNotStored(t *testing.T) {
	f, ctx := newSourceFixture(t), context.Background()
	source := f.create(t, sourceInput(text("pa55")))
	f.api.alerts = f.alerts(3)
	f.api.alerts[2].OccurredAt = f.now.AddDate(0, 0, -31)
	if _, err := f.collector(source).collect(ctx); err != nil || f.stored(t) != 2 {
		t.Fatalf("%d stored, %v, want 2", f.stored(t), err)
	}
	if err := f.sources.SetRetentionDays(ctx, sourceAdmin, 0, "req"); !errors.Is(err, domain.ErrInvalidSecurityRetention) {
		t.Fatalf("0 days = %v", err)
	}
	if err := f.sources.SetRetentionDays(ctx, sourceAdmin, 7, "req"); err != nil {
		t.Fatal(err)
	}
	f.now = f.now.AddDate(0, 0, 8)
	f.sources.purgeEvents(ctx)
	if days, err := f.sources.RetentionDays(ctx); err != nil || days != 7 || f.stored(t) != 0 {
		t.Fatalf("retention %d days (%v), %d events left", days, err, f.stored(t))
	}
}

func TestSourceDelaySpacesTheFailures(t *testing.T) {
	for failures, want := range map[int]time.Duration{0: time.Minute, 1: time.Minute, 2: 2 * time.Minute, 3: 4 * time.Minute, 4: 5 * time.Minute, 1000: 5 * time.Minute} {
		if got := sourceDelay(time.Minute, failures); got != want {
			t.Errorf("sourceDelay(1m, %d) = %s, want %s", failures, got, want)
		}
	}
	if got := sourceDelay(time.Hour, 50); got != time.Hour {
		t.Errorf("a slow source = %s, want its interval", got)
	}
}

// The supervisor with its real timers, on a fake clock.
func TestSourcesAreFollowedChangedAndStopped(t *testing.T) {
	f := newSourceFixture(t)
	synctest.Test(t, func(t *testing.T) {
		f.sources.now = time.Now
		f.sources.reload, f.sources.purge = make(chan struct{}, 1), make(chan struct{}, 1)
		f.now = time.Now()
		f.api.alerts = f.alerts(1)
		f.api.decisions = []domain.SecurityDecision{{Key: "1", Type: "ban", Scope: "Ip", Value: "203.0.113.1", ExpiresAt: f.now.Add(4 * time.Hour)}}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			defer close(done)
			f.sources.Run(ctx)
		}()
		// The database works outside the bubble: a moment of fake time lets
		// each step end.
		settle := func() { time.Sleep(time.Second); synctest.Wait() }
		status := func(id uuid.UUID) domain.SecuritySource {
			source, err := f.repo.SecuritySource(ctx, id)
			if err != nil {
				t.Fatal(err)
			}
			return source
		}
		source := f.create(t, sourceInput(text("pa55")))
		settle()
		if got := status(source.ID); got.Status() != domain.SourceOK || f.stored(t) != 1 {
			t.Fatalf("after the first reading: %s, %d events", got.Status(), f.stored(t))
		}
		time.Sleep(3 * time.Minute)
		synctest.Wait()
		if cycles := f.api.cycles; cycles != 4 {
			t.Fatalf("%d readings in 3 minutes, want 4", cycles)
		}
		f.api.set(func() { f.api.failure = &domain.SourceError{Code: domain.SourceErrConnection} })
		time.Sleep(30 * time.Minute)
		synctest.Wait()
		failing := status(source.ID)
		if failing.Status() != domain.SourceFailing || failing.LastSuccessAt == nil || failing.LastError != domain.SourceErrConnection {
			t.Fatalf("failing source = %+v", failing.SecuritySourceState)
		}
		if since := time.Since(*failing.FailingSince); since < 29*time.Minute {
			t.Fatalf("failing for %s, want the first failure", since)
		}
		if warnings := f.logs.FilterMessage("a security source cannot be read").Len(); warnings != 1 {
			t.Fatalf("%d warnings for one failure", warnings)
		}
		if limits := len(f.api.limits); limits > 14 {
			t.Fatalf("%d readings: a failing source is not spaced", limits)
		}
		// A change starts again at once, without waiting for the spacing.
		f.api.set(func() { f.api.failure = nil })
		input := sourceInput(text("new"))
		if _, err := f.sources.UpdateSource(ctx, sourceAdmin, source.ID, input, "req"); err != nil {
			t.Fatal(err)
		}
		settle()
		if got := status(source.ID); got.Status() != domain.SourceOK {
			t.Fatalf("after the change: %s", got.Status())
		}
		input.Enabled, input.Secret = false, nil
		if _, err := f.sources.UpdateSource(ctx, sourceAdmin, source.ID, input, "req"); err != nil {
			t.Fatal(err)
		}
		settle()
		before := f.api.cycles
		time.Sleep(10 * time.Minute)
		synctest.Wait()
		if f.api.cycles != before {
			t.Fatal("a disabled source is still read")
		}
		if err := f.sources.DeleteSource(ctx, sourceAdmin, source.ID, "req"); err != nil || f.stored(t) != 0 {
			t.Fatalf("delete = %v, %d events left", err, f.stored(t))
		}
		cancel()
		<-done
		if f.api.closed != len(f.api.opened) {
			t.Fatalf("%d sessions opened, %d closed", len(f.api.opened), f.api.closed)
		}
		for _, entry := range f.logs.All() {
			if line := fmt.Sprint(entry.Message, entry.ContextMap()); strings.Contains(line, "pa55") || strings.Contains(line, "127.0.0.1") {
				t.Errorf("a log tells the secret or the address: %s", line)
			}
		}
	})
}

func TestASourceWhoseSecretCannotBeOpenedSaysSo(t *testing.T) {
	f, ctx := newSourceFixture(t), context.Background()
	source := f.create(t, sourceInput(text("pa55")))
	f.sources.box = nil
	f.sources.follow(ctx, source)
	got, err := f.repo.SecuritySource(ctx, source.ID)
	if err != nil || got.Status() != domain.SourceFailing || got.LastError != domain.SourceErrSecrets || len(f.api.opened) != 0 {
		t.Fatalf("source = (%+v, %v), opened %v", got.SecuritySourceState, err, f.api.opened)
	}
	if _, err := f.sources.TestSource(ctx, sourceAdmin, &source.ID, nil, "req"); !errors.Is(err, domain.ErrSecretsUnavailable) {
		t.Fatalf("test = %v", err)
	}
}

func TestTheOverviewTellsUnknownFromZero(t *testing.T) {
	f, ctx := newSourceFixture(t), context.Background()
	overview, err := f.events.Overview(ctx, "")
	if err != nil || overview.CrowdSec != nil || overview.Timelines != nil || len(overview.Sources) != 0 {
		t.Fatalf("without a source = (%+v, %v)", overview, err)
	}
	machine := f.create(t, sourceInput(text("pa55")))
	if overview, err = f.events.Overview(ctx, "24h"); err != nil || overview.CrowdSec == nil || overview.CrowdSec.Alerts != nil || overview.CrowdSec.Decisions != nil {
		t.Fatalf("before the first reading = (%+v, %v)", overview.CrowdSec, err)
	}
	read := func(source domain.SecuritySource) {
		t.Helper()
		truncated, err := f.collector(source).collect(ctx)
		if err != nil {
			t.Fatal(err)
		}
		f.sources.record(ctx, zap.NewNop(), source, domain.SecuritySourceState{}.Succeeded(truncated, f.now))
	}
	// A source read and empty is a true zero.
	read(machine)
	if overview, err = f.events.Overview(ctx, "24h"); err != nil || overview.CrowdSec.Alerts == nil || overview.CrowdSec.Alerts.Total != 0 || overview.CrowdSec.Decisions.Active != 0 {
		t.Fatalf("read and empty = (%+v, %v)", overview.CrowdSec, err)
	}
	f.api.alerts = f.alerts(90)
	f.api.decisions = []domain.SecurityDecision{{Key: "1", Type: "ban", Scope: "Ip", Value: "203.0.113.1", ExpiresAt: f.now.Add(time.Hour)}}
	f.api.truncated = true
	read(machine)
	key := sourceInput(text("key"))
	key.Name, key.Settings.URL, key.Settings.Access, key.Settings.MachineID = "Relais", "http://127.0.0.1:8081", domain.CrowdSecBouncer, ""
	read(f.create(t, key))
	overview, err = f.events.Overview(ctx, "24h")
	if err != nil {
		t.Fatal(err)
	}
	summary := overview.CrowdSec
	if *summary.Alerts != (domain.CrowdSecAlertCounts{Total: 90, Recent: 61, Addresses: 90}) {
		t.Errorf("alerts = %+v", *summary.Alerts)
	}
	// The two sources report the same address: two decisions, one address.
	if *summary.Decisions != (domain.SecurityDecisionCounts{Active: 2, Addresses: 1, Truncated: true}) {
		t.Errorf("decisions = %+v", *summary.Decisions)
	}
	if len(overview.Timelines) != 1 || overview.Timelines[0].SourceID != machine.ID || overview.Timelines[0].Total != 90 {
		t.Errorf("timelines = %+v, want none for the bouncer key", overview.Timelines)
	}
	if len(summary.Scenarios) != 1 || summary.Scenarios[0].Count != 90 || len(overview.Latest) != overviewEvents || overview.Latest[0].SourceName != "Passerelle" {
		t.Errorf("scenarios %+v, %d latest events", summary.Scenarios, len(overview.Latest))
	}
	crowdsec, err := f.events.CrowdSec(ctx, "7d")
	if err != nil || len(crowdsec.Sources) != 2 || crowdsec.Summary.Alerts.Total != 90 || len(crowdsec.Timelines[0].Bars) != 28 {
		t.Errorf("CrowdSec = (%+v, %v)", crowdsec, err)
	}
	if _, err := f.events.Overview(ctx, "1y"); !errors.Is(err, domain.ErrInvalidSecurityWindow) {
		t.Errorf("unknown window = %v", err)
	}
}

func TestSecurityEventRulesWaitForASourceThatAnswers(t *testing.T) {
	f, ctx := newSourceFixture(t), context.Background()
	source := f.create(t, sourceInput(text("pa55")))
	f.api.alerts = f.alerts(30)
	if _, err := f.collector(source).collect(ctx); err != nil {
		t.Fatal(err)
	}
	rule := domain.AlertRule{ID: uuid.New(), Name: "x", Type: domain.AlertRuleSecurityEvents, Enabled: true, Severity: domain.AlertWarning,
		Params: domain.AlertRuleParams{MinEvents: 10, WindowMinutes: 15}}
	for _, step := range []struct {
		state domain.SecuritySourceState
		want  map[uuid.UUID]int
	}{
		{domain.SecuritySourceState{}, map[uuid.UUID]int{}},
		{domain.SecuritySourceState{}.Succeeded(false, f.now), map[uuid.UUID]int{rule.ID: 16}},
		{domain.SecuritySourceState{LastSuccessAt: &f.now}.Failed(&domain.SourceError{Code: domain.SourceErrTimeout}, f.now), map[uuid.UUID]int{}},
	} {
		if err := f.repo.RecordSourceState(ctx, source.Revision(), step.state); err != nil {
			t.Fatal(err)
		}
		sources, counts, err := f.events.SecurityAlertStatus(ctx, []domain.AlertRule{rule}, f.now)
		if err != nil || len(sources) != 1 || len(counts) != len(step.want) || counts[rule.ID] != step.want[rule.ID] {
			t.Errorf("%s source: counts = %v (%v), want %v", sources[0].Status(), counts, err, step.want)
		}
	}
}
