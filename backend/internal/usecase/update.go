package usecase

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"monoops/backend/internal/domain"
	"monoops/backend/internal/ports"

	"github.com/google/uuid"
	"go.uber.org/zap"
)

const (
	auditTargetManager = "manager"
	auditActionUpdate  = "update"

	// updateFirstCheck leaves a Manager that keeps restarting without any
	// request to GitHub.
	updateFirstCheck    = time.Minute
	updateCheckInterval = 24 * time.Hour
	updateCheckRetry    = time.Hour
	// updateCheckTimeout is under the write timeout of the HTTP server.
	updateCheckTimeout = 12 * time.Second
	// updateCheckCooldown is the least time between two requests to GitHub.
	updateCheckCooldown = 30 * time.Second
	// updateWatch is how often the end of a requested update is looked for.
	updateWatch = 5 * time.Second
	// updateAuditDepth is how many recent updates are read in the audit log.
	updateAuditDepth = 50
)

// UpdateCheckFailure tells why the last check failed; empty otherwise.
type UpdateCheckFailure string

const (
	UpdateCheckUnreachable UpdateCheckFailure = "unreachable"
	UpdateCheckRateLimited UpdateCheckFailure = "rate_limited"
	UpdateCheckInvalid     UpdateCheckFailure = "invalid_release"
)

// UpdateConfig describes this build and the settings of the service.
type UpdateConfig struct {
	// Version is the running version, "dev" for a local build.
	Version string
	// Arch is the architecture of the archives, as named by Go.
	Arch           string
	CheckEnabled   bool
	InstallEnabled bool
	// InContainer: the files belong to an image, which only Docker replaces.
	InContainer bool
}

// UpdateStatus is what the interface shows about the versions.
type UpdateStatus struct {
	CurrentVersion string
	CheckEnabled   bool
	// CheckedAt is the last successful check.
	CheckedAt    *time.Time
	CheckFailure UpdateCheckFailure
	Latest       *domain.Release
	// Newer: the latest release is newer than the running version; Major:
	// it changes the major version; Installable: it is signed and has an
	// archive for this machine.
	Newer, Major, Installable bool
	Updater                   domain.UpdaterReason
	Run                       *domain.UpdateRun
}

// UpdateUsecase follows the published releases and hands an update to the
// privileged unit (SPEC_ADMINISTRATION.md § 8 quater). Run owns the daily
// check and records the outcome of an update, which usually ends after the
// restart of the Manager that requested it. Callers of Check and Request
// must hold domain.PermManageUpdates; the HTTP layer enforces it.
type UpdateUsecase struct {
	source   ports.ReleaseSource
	runner   ports.UpdateRunner
	audit    ports.AuditRecorder
	auditLog ports.AuditReader
	backups  ports.ActivityProbe
	config   UpdateConfig
	// current is nil for a local build, which has no version to compare.
	current *domain.Version
	logger  *zap.Logger
	now     func() time.Time

	// checking serialises the requests to GitHub, starting the updates.
	checking sync.Mutex
	starting sync.Mutex

	mu          sync.Mutex
	latest      *domain.Release
	checkedAt   *time.Time
	attemptedAt time.Time
	failure     UpdateCheckFailure
	requested   chan struct{}
}

func NewUpdateUsecase(source ports.ReleaseSource, runner ports.UpdateRunner, audit ports.AuditRecorder, auditLog ports.AuditReader, backups ports.ActivityProbe, config UpdateConfig, logger *zap.Logger) *UpdateUsecase {
	u := &UpdateUsecase{
		source: source, runner: runner, audit: audit, auditLog: auditLog, backups: backups, config: config,
		logger: logger, now: time.Now, requested: make(chan struct{}, 1),
	}
	if version, err := domain.ParseVersion(config.Version); err == nil {
		u.current = &version
	}
	return u
}

// Status returns the versions and the last update, without any request to
// GitHub.
func (u *UpdateUsecase) Status(ctx context.Context) UpdateStatus {
	status := UpdateStatus{CurrentVersion: u.config.Version, CheckEnabled: u.config.CheckEnabled, Updater: u.updater(ctx)}
	u.mu.Lock()
	status.Latest, status.CheckedAt, status.CheckFailure = u.latest, u.checkedAt, u.failure
	u.mu.Unlock()
	if release := status.Latest; release != nil {
		status.Newer = u.current != nil && release.Version.Compare(*u.current) > 0
		status.Major = status.Newer && release.Version.Major > u.current.Major
		status.Installable = release.InstallableOn(u.config.Arch)
	}
	run, err := u.runner.LastRun(ctx)
	if err != nil {
		u.logger.Warn("Could not read the last update", zap.Error(err))
	}
	status.Run = run
	return status
}

func (u *UpdateUsecase) updater(ctx context.Context) domain.UpdaterReason {
	switch {
	case u.config.InContainer:
		return domain.UpdaterContainer
	case !u.config.InstallEnabled:
		return domain.UpdaterDisabled
	case u.current == nil:
		return domain.UpdaterDevelopment
	}
	return u.runner.Availability(ctx)
}

// Check asks GitHub for the latest release now, unless it was just asked.
// A failure is part of the returned status.
func (u *UpdateUsecase) Check(ctx context.Context) UpdateStatus {
	u.checking.Lock()
	defer u.checking.Unlock()
	u.mu.Lock()
	recent := !u.attemptedAt.IsZero() && u.now().Sub(u.attemptedAt) < updateCheckCooldown
	u.mu.Unlock()
	if !recent {
		u.check(ctx)
	}
	return u.Status(ctx)
}

// check reports whether GitHub answered; the last known release is kept
// after a failure.
func (u *UpdateUsecase) check(ctx context.Context) bool {
	ctx, cancel := context.WithTimeout(ctx, updateCheckTimeout)
	defer cancel()
	release, err := u.source.Latest(ctx)
	now := u.now().UTC()
	u.mu.Lock()
	defer u.mu.Unlock()
	u.attemptedAt = now
	if err != nil {
		u.failure = checkFailure(err)
		u.logger.Warn("Could not read the latest release", zap.Error(err))
		return false
	}
	u.latest, u.checkedAt, u.failure = &release, &now, ""
	return true
}

func checkFailure(err error) UpdateCheckFailure {
	switch {
	case errors.Is(err, domain.ErrReleaseRateLimited):
		return UpdateCheckRateLimited
	case errors.Is(err, domain.ErrReleaseInvalid):
		return UpdateCheckInvalid
	}
	return UpdateCheckUnreachable
}

// Request starts the update to the version the administrator confirmed. A
// major version also needs its number typed as confirmation.
func (u *UpdateUsecase) Request(ctx context.Context, actor domain.User, version, confirmation, requestID string) error {
	target, err := domain.ParseVersion(version)
	if err != nil {
		return err
	}
	u.starting.Lock()
	defer u.starting.Unlock()
	status := u.Status(ctx)
	switch {
	case status.Updater == domain.UpdaterDisabled:
		return domain.ErrUpdateDisabled
	case status.Updater != domain.UpdaterReady:
		return fmt.Errorf("%w: %s", domain.ErrUpdaterUnavailable, status.Updater)
	case status.Run != nil && status.Run.State == domain.UpdateRunning:
		return domain.ErrActionInProgress
	case status.Latest == nil || status.Latest.Version != target:
		return domain.ErrUpdateVersionChanged
	case !status.Newer || !status.Installable:
		return domain.ErrNoUpdate
	case status.Major && confirmation != target.String():
		return domain.ErrUpdateConfirmation
	case u.backups != nil && u.backups.Busy():
		return domain.ErrBackupAlreadyRunning
	}
	entry := domain.AuditEntry{
		Actor: actor.Username, TargetType: auditTargetManager, TargetID: target.String(), Action: auditActionUpdate,
		RequestID: requestID, Outcome: domain.AuditRequested,
	}
	// No trace, no update.
	if err := u.audit.RecordAudit(ctx, entry); err != nil {
		return fmt.Errorf("record audit: %w", err)
	}
	request := domain.UpdateRequest{
		ID: uuid.New(), Target: target, Actor: actor.Username, RequestID: requestID, RequestedAt: u.now().UTC(),
	}
	if err := u.runner.Start(ctx, request); err != nil {
		entry.Outcome = domain.AuditFailure
		if auditErr := u.audit.RecordAudit(ctx, entry); auditErr != nil {
			return errors.Join(err, fmt.Errorf("record audit: %w", auditErr))
		}
		return err
	}
	u.logger.Info("Update requested", zap.String("from", u.config.Version), zap.String("to", target.String()), zap.String("actor", actor.Username))
	select {
	case u.requested <- struct{}{}:
	default:
	}
	return nil
}

// Run checks the releases once a day and records how the last update ended,
// until ctx is cancelled.
func (u *UpdateUsecase) Run(ctx context.Context) {
	check := time.NewTimer(updateFirstCheck)
	defer check.Stop()
	if !u.config.CheckEnabled {
		check.Stop()
	}
	watch := time.NewTicker(updateWatch)
	defer watch.Stop()
	// The update that restarted the Manager may still be running.
	watching := !u.recordOutcome(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case <-check.C:
			next := updateCheckInterval
			u.checking.Lock()
			if !u.check(ctx) {
				next = updateCheckRetry
			}
			u.checking.Unlock()
			check.Reset(next)
		case <-u.requested:
			watching = true
		case <-watch.C:
			if watching {
				watching = !u.recordOutcome(ctx)
			}
		}
	}
}

// recordOutcome writes the audit entry of a finished update and reports
// whether there is nothing left to follow. The audit log itself tells
// whether the entry exists: after a rollback, the database is the one saved
// before the update.
func (u *UpdateUsecase) recordOutcome(ctx context.Context) bool {
	run, err := u.runner.LastRun(ctx)
	if err != nil {
		u.logger.Warn("Could not read the last update", zap.Error(err))
		return false
	}
	if run == nil {
		return true
	}
	if run.State == domain.UpdateRunning {
		return false
	}
	target := run.Request.Target.String()
	entries, err := u.auditLog.ListAudit(ctx, domain.AuditFilter{TargetType: auditTargetManager, Action: auditActionUpdate, Limit: updateAuditDepth})
	if err != nil {
		u.logger.Warn("Could not read the audit of the last update", zap.Error(err))
		return false
	}
	for _, entry := range entries {
		if entry.RequestID == run.Request.RequestID && entry.TargetID == target && entry.Outcome != domain.AuditRequested {
			return true
		}
	}
	entry := domain.AuditEntry{
		Actor: run.Request.Actor, TargetType: auditTargetManager, TargetID: target, Action: auditActionUpdate,
		RequestID: run.Request.RequestID, Outcome: domain.AuditSuccess,
	}
	fields := []zap.Field{zap.String("from", run.From), zap.String("to", target)}
	if run.State == domain.UpdateFailed {
		entry.Outcome = domain.AuditFailure
		u.logger.Warn("Update failed", append(fields, zap.String("failure", string(run.Failure)),
			zap.String("rollback", string(run.Rollback)), zap.String("detail", run.Message))...)
	} else {
		u.logger.Info("Update done", fields...)
	}
	if err := u.audit.RecordAudit(ctx, entry); err != nil {
		u.logger.Error("Could not audit the update", append(fields, zap.Error(err))...)
		return false
	}
	return true
}
