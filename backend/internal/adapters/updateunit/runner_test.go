package updateunit

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"monoops/backend/internal/domain"
	"monoops/backend/internal/updatejob"

	"github.com/google/uuid"
)

type fakeUnits struct {
	err    error
	active bool
	calls  []string
}

func (f *fakeUnits) Request(_ context.Context, name string, verb domain.UnitVerb) error {
	f.calls = append(f.calls, string(verb)+" "+name)
	return f.err
}

func (f *fakeUnits) Active(_ context.Context, name string) (bool, error) {
	if name != Unit {
		return false, errors.New("unexpected unit " + name)
	}
	return f.active, nil
}

func setup(t *testing.T, units *fakeUnits, polkit bool, polkitErr error) *Runner {
	t.Helper()
	directory := t.TempDir()
	runner := NewRunner(Config{
		RequestPath: filepath.Join(directory, "request.json"), StatusPath: filepath.Join(directory, "status.json"),
	}, units, func(context.Context) (bool, error) { return polkit, polkitErr })
	runner.unitFiles = []string{filepath.Join(directory, Unit)}
	return runner
}

func newRequest() domain.UpdateRequest {
	return domain.UpdateRequest{
		ID: uuid.New(), Target: domain.Version{Major: 3, Minor: 3}, Actor: "admin", RequestID: "r-1",
		RequestedAt: time.Now().UTC().Add(-time.Minute).Truncate(time.Second),
	}
}

func TestAvailability(t *testing.T) {
	for name, test := range map[string]struct {
		installed bool
		polkit    bool
		err       error
		want      domain.UpdaterReason
	}{
		"ready":     {true, true, nil, domain.UpdaterReady},
		"no unit":   {false, true, nil, domain.UpdaterNotInstalled},
		"no polkit": {true, false, nil, domain.UpdaterPolkitMissing},
		"no bus":    {true, false, domain.ErrSystemdUnavailable, domain.UpdaterNoSystemd},
	} {
		t.Run(name, func(t *testing.T) {
			runner := setup(t, &fakeUnits{}, test.polkit, test.err)
			if test.installed {
				if err := os.WriteFile(runner.unitFiles[0], nil, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if got := runner.Availability(context.Background()); got != test.want {
				t.Errorf("got %q, want %q", got, test.want)
			}
		})
	}
}

func TestStartThenFollow(t *testing.T) {
	units := &fakeUnits{active: true}
	runner := setup(t, units, true, nil)
	ctx := context.Background()
	if run, err := runner.LastRun(ctx); run != nil || err != nil {
		t.Fatalf("no update yet: %v, %v", run, err)
	}
	request := newRequest()
	if err := runner.Start(ctx, request); err != nil {
		t.Fatal(err)
	}
	if len(units.calls) != 1 || units.calls[0] != "start monoops-update.service" {
		t.Errorf("calls = %v", units.calls)
	}
	run, err := runner.LastRun(ctx)
	if err != nil || run.State != domain.UpdateRunning || run.Stage != domain.UpdateStarting || run.Request != request {
		t.Fatalf("got %+v, %v", run, err)
	}
	if err := updatejob.WriteStatus(runner.config.StatusPath, domain.UpdateRun{
		Request: request, From: "3.2.4", State: domain.UpdateRunning, Stage: domain.UpdateInstall, StartedAt: request.RequestedAt,
	}); err != nil {
		t.Fatal(err)
	}
	if run, err := runner.LastRun(ctx); err != nil || run.Stage != domain.UpdateInstall || run.From != "3.2.4" {
		t.Errorf("got %+v, %v", run, err)
	}
	units.active = false
	if run, err := runner.LastRun(ctx); err != nil || run.State != domain.UpdateFailed || run.Failure != domain.UpdateFailureInterrupted {
		t.Errorf("a unit gone without a result was interrupted: %+v, %v", run, err)
	}
}

func TestStartFailuresLeaveNoRequest(t *testing.T) {
	for failure, want := range map[domain.UnitActionFailure]error{
		domain.ActionNotAllowed: domain.ErrUpdateNotAllowed, domain.ActionNotFound: domain.ErrUpdaterUnavailable,
	} {
		runner := setup(t, &fakeUnits{err: &domain.UnitActionError{Failure: failure, Err: errors.New("refused")}}, true, nil)
		if err := runner.Start(context.Background(), newRequest()); !errors.Is(err, want) {
			t.Errorf("%s: got %v, want %v", failure, err, want)
		}
		if run, err := runner.LastRun(context.Background()); run != nil || err != nil {
			t.Errorf("%s: an update that never started must not be shown: %v, %v", failure, run, err)
		}
	}
}

func TestStartWithoutExchangeDirectory(t *testing.T) {
	units := &fakeUnits{}
	runner := setup(t, units, true, nil)
	runner.config.RequestPath = filepath.Join(t.TempDir(), "missing", "request.json")
	if err := runner.Start(context.Background(), newRequest()); !errors.Is(err, domain.ErrUpdaterUnavailable) || len(units.calls) != 0 {
		t.Errorf("got %v, calls %v", err, units.calls)
	}
}
