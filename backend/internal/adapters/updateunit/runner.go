// Package updateunit hands an update to monoops-update.service: it writes
// the request, starts the unit by D-Bus (allowed by polkit for this unit and
// the verb start only) and reads the progress written by monoops-updater
// (SPEC_ADMINISTRATION.md § 8 quater).
package updateunit

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"

	"monoops/backend/internal/domain"
	"monoops/backend/internal/ports"
	"monoops/backend/internal/updatejob"
)

// Unit is the only unit this adapter ever starts.
const Unit = "monoops-update.service"

// unitFiles are where the unit may be installed: install.sh, or a package.
var unitFiles = []string{
	"/etc/systemd/system/" + Unit, "/usr/lib/systemd/system/" + Unit, "/lib/systemd/system/" + Unit,
}

// Config locates the exchange files.
type Config struct {
	RequestPath string
	StatusPath  string
}

// unitStarter is the part of systemd.Controller used here.
type unitStarter interface {
	Request(ctx context.Context, name string, verb domain.UnitVerb) error
	Active(ctx context.Context, name string) (bool, error)
}

var _ ports.UpdateRunner = (*Runner)(nil)

type Runner struct {
	config    Config
	units     unitStarter
	hasPolkit func(ctx context.Context) (bool, error)
	unitFiles []string
	now       func() time.Time
}

func NewRunner(config Config, units unitStarter, hasPolkit func(ctx context.Context) (bool, error)) *Runner {
	return &Runner{config: config, units: units, hasPolkit: hasPolkit, unitFiles: unitFiles, now: time.Now}
}

func (r *Runner) Availability(ctx context.Context) domain.UpdaterReason {
	installed := false
	for _, path := range r.unitFiles {
		if _, err := os.Stat(path); err == nil {
			installed = true
			break
		}
	}
	if !installed {
		return domain.UpdaterNotInstalled
	}
	found, err := r.hasPolkit(ctx)
	switch {
	case err != nil:
		return domain.UpdaterNoSystemd
	case !found:
		return domain.UpdaterPolkitMissing
	}
	return domain.UpdaterReady
}

func (r *Runner) LastRun(ctx context.Context) (*domain.UpdateRun, error) {
	request, err := updatejob.ReadRequest(r.config.RequestPath)
	if err != nil || request == nil {
		return nil, err
	}
	// The unit is read before its progress: one that ends in between has
	// already written its result.
	active, err := r.units.Active(ctx, Unit)
	if err != nil {
		return nil, err
	}
	progress, err := updatejob.ReadStatus(r.config.StatusPath, *request)
	if err != nil {
		return nil, fmt.Errorf("read the progress of the update: %w", err)
	}
	run := domain.ResolveUpdateRun(*request, progress, active, r.now())
	return &run, nil
}

func (r *Runner) Start(ctx context.Context, request domain.UpdateRequest) error {
	if err := updatejob.WriteRequest(r.config.RequestPath, request); err != nil {
		return fmt.Errorf("%w: %v", domain.ErrUpdaterUnavailable, err)
	}
	err := r.units.Request(ctx, Unit, domain.UnitStart)
	if err == nil {
		return nil
	}
	// Nothing started: the request must not be read as an interrupted run.
	if removeErr := os.Remove(r.config.RequestPath); removeErr != nil {
		err = errors.Join(err, removeErr)
	}
	var actionErr *domain.UnitActionError
	if errors.As(err, &actionErr) && actionErr.Failure == domain.ActionNotAllowed {
		return fmt.Errorf("%w: %v", domain.ErrUpdateNotAllowed, err)
	}
	return fmt.Errorf("%w: %v", domain.ErrUpdaterUnavailable, err)
}
