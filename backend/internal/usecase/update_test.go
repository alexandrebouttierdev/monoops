package usecase

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"monoops/backend/internal/domain"

	"go.uber.org/zap"
)

type fakeReleases struct {
	mu      sync.Mutex
	release domain.Release
	err     error
	calls   int
}

func (f *fakeReleases) Latest(context.Context) (domain.Release, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	return f.release, f.err
}

func (f *fakeReleases) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

type fakeUpdater struct {
	mu       sync.Mutex
	reason   domain.UpdaterReason
	run      *domain.UpdateRun
	runErr   error
	startErr error
	started  []domain.UpdateRequest
}

func (f *fakeUpdater) Availability(context.Context) domain.UpdaterReason { return f.reason }

func (f *fakeUpdater) LastRun(context.Context) (*domain.UpdateRun, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.run, f.runErr
}

func (f *fakeUpdater) Start(_ context.Context, request domain.UpdateRequest) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.startErr != nil {
		return f.startErr
	}
	f.started = append(f.started, request)
	f.run = &domain.UpdateRun{Request: request, State: domain.UpdateRunning, Stage: domain.UpdateStarting}
	return nil
}

func (f *fakeUpdater) finish(state domain.UpdateState) {
	f.mu.Lock()
	defer f.mu.Unlock()
	done := *f.run
	done.State = state
	f.run = &done
}

// auditTrail is both sides of the audit log.
type auditTrail struct {
	fakeAudit
	mu sync.Mutex
}

func (a *auditTrail) RecordAudit(ctx context.Context, entry domain.AuditEntry) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.fakeAudit.RecordAudit(ctx, entry)
}

func (a *auditTrail) ListAudit(_ context.Context, filter domain.AuditFilter) ([]domain.AuditRecord, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	var records []domain.AuditRecord
	for _, entry := range slices.Backward(a.entries) {
		if entry.TargetType == filter.TargetType && entry.Action == filter.Action {
			records = append(records, domain.AuditRecord{AuditEntry: entry})
		}
	}
	return records, nil
}

func (a *auditTrail) outcomes() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	var outcomes []string
	for _, entry := range a.entries {
		outcomes = append(outcomes, entry.Actor+" "+entry.TargetType+" "+entry.TargetID+" "+entry.Action+" "+entry.Outcome)
	}
	return outcomes
}

type busy bool

func (b busy) Busy() bool { return bool(b) }

func signedRelease(version domain.Version) domain.Release {
	return domain.Release{Version: version, Notes: "notes", Assets: []string{
		domain.ReleaseArchive(version, "amd64"), domain.ReleaseChecksums, domain.ReleaseSignature,
	}}
}

type updateFixture struct {
	releases *fakeReleases
	updater  *fakeUpdater
	audit    *auditTrail
	config   UpdateConfig
	backups  busy
}

func newUpdateFixture() *updateFixture {
	return &updateFixture{
		releases: &fakeReleases{release: signedRelease(domain.Version{Major: 3, Minor: 3})}, updater: &fakeUpdater{}, audit: &auditTrail{},
		config: UpdateConfig{Version: "3.2.4", Arch: "amd64", CheckEnabled: true, InstallEnabled: true},
	}
}

func (f *updateFixture) usecase() *UpdateUsecase {
	return NewUpdateUsecase(f.releases, f.updater, f.audit, f.audit, f.backups, f.config, zap.NewNop())
}

var updateAdmin = domain.User{Username: "admin", Role: domain.RoleAdmin}

func TestUpdateStatusComparesTheVersions(t *testing.T) {
	for name, test := range map[string]struct {
		current, arch             string
		latest                    domain.Version
		newer, major, installable bool
		reason                    domain.UpdaterReason
	}{
		"newer minor":       {"3.2.4", "amd64", domain.Version{Major: 3, Minor: 3}, true, false, true, ""},
		"newer major":       {"3.2.4", "amd64", domain.Version{Major: 4}, true, true, true, ""},
		"same version":      {"3.3.0", "amd64", domain.Version{Major: 3, Minor: 3}, false, false, true, ""},
		"older release":     {"3.10.0", "amd64", domain.Version{Major: 3, Minor: 9}, false, false, true, ""},
		"other processor":   {"3.2.4", "arm64", domain.Version{Major: 3, Minor: 3}, true, false, false, ""},
		"development build": {"dev", "amd64", domain.Version{Major: 3, Minor: 3}, false, false, true, domain.UpdaterDevelopment},
	} {
		t.Run(name, func(t *testing.T) {
			f := newUpdateFixture()
			f.config.Version, f.config.Arch = test.current, test.arch
			f.releases.release = signedRelease(test.latest)
			status := f.usecase().Check(context.Background())
			if status.Newer != test.newer || status.Major != test.major || status.Installable != test.installable || status.Updater != test.reason {
				t.Errorf("got %+v", status)
			}
			if status.CheckedAt == nil || status.CheckFailure != "" {
				t.Errorf("check = %v %q", status.CheckedAt, status.CheckFailure)
			}
		})
	}
}

func TestUpdateCheckKeepsTheLastReleaseAfterAFailure(t *testing.T) {
	f := newUpdateFixture()
	u := f.usecase()
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	u.now = func() time.Time { return now }
	if status := u.Status(context.Background()); status.Latest != nil || status.CheckedAt != nil || f.releases.count() != 0 {
		t.Fatalf("Status must not call GitHub: %+v", status)
	}
	first := u.Check(context.Background())
	if u.Check(context.Background()); f.releases.count() != 1 {
		t.Errorf("%d requests: a second click must not call GitHub again", f.releases.count())
	}
	for failure, want := range map[error]UpdateCheckFailure{
		domain.ErrReleaseUnreachable: UpdateCheckUnreachable, domain.ErrReleaseRateLimited: UpdateCheckRateLimited,
		domain.ErrReleaseInvalid: UpdateCheckInvalid,
	} {
		now = now.Add(time.Minute)
		f.releases.err = failure
		status := u.Check(context.Background())
		if status.CheckFailure != want || status.Latest == nil || !status.CheckedAt.Equal(*first.CheckedAt) {
			t.Errorf("%v: got %+v", failure, status)
		}
	}
}

func TestUpdateRequest(t *testing.T) {
	f := newUpdateFixture()
	u := f.usecase()
	u.Check(context.Background())
	if err := u.Request(context.Background(), updateAdmin, "3.3.0", "", "r-1"); err != nil {
		t.Fatal(err)
	}
	if len(f.updater.started) != 1 {
		t.Fatalf("started = %v", f.updater.started)
	}
	if request := f.updater.started[0]; request.Target.String() != "3.3.0" || request.Actor != "admin" || request.RequestID != "r-1" {
		t.Errorf("request = %+v", request)
	}
	if got := f.audit.outcomes(); !slices.Equal(got, []string{"admin manager 3.3.0 update requested"}) {
		t.Errorf("audit = %v", got)
	}
	if err := u.Request(context.Background(), updateAdmin, "3.3.0", "", "r-2"); !errors.Is(err, domain.ErrActionInProgress) {
		t.Errorf("a second update: %v", err)
	}
}

func TestUpdateRequestRefusals(t *testing.T) {
	major := domain.Version{Major: 4}
	for name, test := range map[string]struct {
		change       func(*updateFixture)
		version      string
		confirmation string
		want         error
	}{
		"not a version":      {nil, "latest", "", domain.ErrInvalidVersion},
		"disabled":           {func(f *updateFixture) { f.config.InstallEnabled = false }, "3.3.0", "", domain.ErrUpdateDisabled},
		"development build":  {func(f *updateFixture) { f.config.Version = "dev" }, "3.3.0", "", domain.ErrUpdaterUnavailable},
		"unit missing":       {func(f *updateFixture) { f.updater.reason = domain.UpdaterNotInstalled }, "3.3.0", "", domain.ErrUpdaterUnavailable},
		"another version":    {nil, "3.4.0", "", domain.ErrUpdateVersionChanged},
		"same version":       {func(f *updateFixture) { f.config.Version = "3.3.0" }, "3.3.0", "", domain.ErrNoUpdate},
		"unsigned":           {func(f *updateFixture) { f.releases.release.Assets = f.releases.release.Assets[:2] }, "3.3.0", "", domain.ErrNoUpdate},
		"major unconfirmed":  {func(f *updateFixture) { f.releases.release = signedRelease(major) }, "4.0.0", "", domain.ErrUpdateConfirmation},
		"major misconfirmed": {func(f *updateFixture) { f.releases.release = signedRelease(major) }, "4.0.0", "4.0", domain.ErrUpdateConfirmation},
		"backup in progress": {func(f *updateFixture) { f.backups = true }, "3.3.0", "", domain.ErrBackupAlreadyRunning},
		"audit unavailable":  {func(f *updateFixture) { f.audit.err = errors.New("database is locked") }, "3.3.0", "", nil},
	} {
		t.Run(name, func(t *testing.T) {
			f := newUpdateFixture()
			if test.change != nil {
				test.change(f)
			}
			u := f.usecase()
			u.Check(context.Background())
			err := u.Request(context.Background(), updateAdmin, test.version, test.confirmation, "r-1")
			if err == nil || (test.want != nil && !errors.Is(err, test.want)) {
				t.Errorf("got %v, want %v", err, test.want)
			}
			if len(f.updater.started) != 0 || len(f.audit.outcomes()) != 0 {
				t.Errorf("started %v, audit %v", f.updater.started, f.audit.outcomes())
			}
		})
	}
}

func TestUpdateRequestAcceptsAConfirmedMajorVersion(t *testing.T) {
	f := newUpdateFixture()
	f.releases.release = signedRelease(domain.Version{Major: 4})
	u := f.usecase()
	u.Check(context.Background())
	if err := u.Request(context.Background(), updateAdmin, "4.0.0", "4.0.0", "r-1"); err != nil {
		t.Error(err)
	}
}

func TestUpdateRequestAuditsARefusedStart(t *testing.T) {
	f := newUpdateFixture()
	f.updater.startErr = domain.ErrUpdateNotAllowed
	u := f.usecase()
	u.Check(context.Background())
	if err := u.Request(context.Background(), updateAdmin, "3.3.0", "", "r-1"); !errors.Is(err, domain.ErrUpdateNotAllowed) {
		t.Fatal(err)
	}
	if got := f.audit.outcomes(); !slices.Equal(got, []string{"admin manager 3.3.0 update requested", "admin manager 3.3.0 update failure"}) {
		t.Errorf("audit = %v", got)
	}
}

func TestUpdateRunChecksOnceADay(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newUpdateFixture()
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() { defer close(done); f.usecase().Run(ctx) }()
		time.Sleep(30 * time.Second)
		if f.releases.count() != 0 {
			t.Error("a Manager that just started must not call GitHub yet")
		}
		time.Sleep(time.Minute)
		if f.releases.count() != 1 {
			t.Errorf("first check: %d requests", f.releases.count())
		}
		f.releases.mu.Lock()
		f.releases.err = domain.ErrReleaseUnreachable
		f.releases.mu.Unlock()
		time.Sleep(24 * time.Hour)
		if f.releases.count() != 2 {
			t.Errorf("after a day: %d requests", f.releases.count())
		}
		time.Sleep(time.Hour)
		if f.releases.count() != 3 {
			t.Errorf("a failed check is retried within the hour: %d requests", f.releases.count())
		}
		cancel()
		<-done
	})
}

func TestUpdateRunWithoutAutomaticChecks(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newUpdateFixture()
		f.config.CheckEnabled = false
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() { defer close(done); f.usecase().Run(ctx) }()
		time.Sleep(72 * time.Hour)
		if f.releases.count() != 0 {
			t.Errorf("%d requests while the checks are off", f.releases.count())
		}
		cancel()
		<-done
	})
}

// The Manager that requested the update is gone when it ends: the next one
// writes the outcome, once.
func TestUpdateOutcomeIsAuditedAfterTheRestart(t *testing.T) {
	for state, outcome := range map[domain.UpdateState]string{domain.UpdateSucceeded: "success", domain.UpdateFailed: "failure"} {
		synctest.Test(t, func(t *testing.T) {
			f := newUpdateFixture()
			before := f.usecase()
			before.Check(t.Context())
			if err := before.Request(t.Context(), updateAdmin, "3.3.0", "", "r-1"); err != nil {
				t.Fatal(err)
			}
			want := []string{"admin manager 3.3.0 update requested"}
			for restart := range 2 {
				ctx, cancel := context.WithCancel(t.Context())
				done := make(chan struct{})
				go func() { defer close(done); f.usecase().Run(ctx) }()
				time.Sleep(20 * time.Second)
				if restart == 0 {
					if got := f.audit.outcomes(); !slices.Equal(got, want) {
						t.Errorf("while it runs: %v", got)
					}
					f.updater.finish(state)
					want = append(want, "admin manager 3.3.0 update "+outcome)
				}
				time.Sleep(20 * time.Second)
				cancel()
				<-done
				if got := f.audit.outcomes(); !slices.Equal(got, want) {
					t.Errorf("after restart %d: %v", restart, got)
				}
			}
		})
	}
}

// The files of a container belong to its image: the update is announced,
// never started, whatever the other settings.
func TestUpdateInAContainerIsOnlyAnnounced(t *testing.T) {
	for _, enabled := range []bool{true, false} {
		f := newUpdateFixture()
		f.config.InContainer, f.config.InstallEnabled = true, enabled
		u := f.usecase()
		if status := u.Check(context.Background()); !status.Newer || status.Updater != domain.UpdaterContainer {
			t.Errorf("status = %+v", status)
		}
		if err := u.Request(context.Background(), updateAdmin, "3.3.0", "", "request"); !errors.Is(err, domain.ErrUpdaterUnavailable) {
			t.Errorf("request = %v", err)
		}
		if len(f.audit.entries) != 0 {
			t.Errorf("audit = %+v", f.audit.entries)
		}
	}
}
