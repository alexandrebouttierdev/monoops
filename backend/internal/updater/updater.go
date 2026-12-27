// Package updater installs a published release of MonoOps in place of the
// running one. It runs as root in monoops-update.service, started by the
// Manager (SPEC_ADMINISTRATION.md § 8 quater). It takes nothing from the
// Manager but the version an administrator confirmed: the repository and the
// signing keys are compiled in, and only the latest release is accepted.
//
// Nothing is replaced before the release is authenticated and the database,
// the programs and the units are saved; a new version that does not start is
// replaced by the previous one, with its database.
package updater

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"monoops/backend/internal/domain"
	"monoops/backend/internal/releasesign"
	"monoops/backend/internal/updatejob"
)

const (
	downloadTimeout = 15 * time.Minute
	installTimeout  = 10 * time.Minute
	// rollbackTimeout stays below TimeoutStopSec= of monoops-update.service.
	rollbackTimeout = 9 * time.Minute

	maxChecksumsBytes = 64 << 10
	maxSignatureBytes = 4 << 10
	maxArchiveBytes   = 512 << 20
)

// Config locates the files; Root is "/" except in the tests.
type Config struct {
	// Version is the installed version: the updater ships with the Manager.
	Version      string
	Arch         string
	RequestPath  string
	StatusPath   string
	StateDir     string
	Root         string
	DatabasePath string
}

type releaseSource interface {
	Latest(ctx context.Context) (domain.Release, error)
	Download(ctx context.Context, version domain.Version, name string, limit int64, destination io.Writer) error
}

// installer replaces the installed files by those of a payload.
type installer interface {
	Install(ctx context.Context, payload string) error
}

// serviceControl drives monoops.service.
type serviceControl interface {
	Stop(ctx context.Context) error
	// Start reloads the units first: a rollback restores them.
	Start(ctx context.Context) error
	State(ctx context.Context) (ServiceState, error)
}

// ServiceState is what systemd says about the service.
type ServiceState struct {
	Failed   bool
	Restarts int
}

// healthProbe reads the version and the database state of the Manager.
type healthProbe interface {
	Probe(ctx context.Context) (Health, error)
}

// Health is the part of /api/v1/health the updater needs.
type Health struct{ Version, Database string }

type Updater struct {
	config   Config
	releases releaseSource
	install  installer
	service  serviceControl
	health   healthProbe
	keys     []ed25519.PublicKey
	logf     func(format string, args ...any)
	now      func() time.Time
	waits    waits
	free     func(path string) (uint64, error)
}

func New(config Config, releases releaseSource, install installer, service serviceControl, health healthProbe, keys []ed25519.PublicKey, logf func(string, ...any)) *Updater {
	return &Updater{
		config: config, releases: releases, install: install, service: service, health: health, keys: keys,
		logf: logf, now: time.Now, waits: defaultWaits, free: freeBytes,
	}
}

// failure is an error with the cause shown by the interface.
type failure struct {
	cause domain.UpdateFailure
	err   error
}

func (f *failure) Error() string { return f.err.Error() }
func (f *failure) Unwrap() error { return f.err }

func fail(cause domain.UpdateFailure, format string, args ...any) error {
	return &failure{cause: cause, err: fmt.Errorf(format, args...)}
}

// Run installs the requested version. The error it returns is also in the
// progress file, except when there is no valid request to answer.
func (u *Updater) Run(ctx context.Context) error {
	unlock, err := u.lock()
	if err != nil {
		return err
	}
	defer unlock()
	request, err := updatejob.ReadRequest(u.config.RequestPath)
	if err != nil {
		return fmt.Errorf("read the update request: %w", err)
	}
	if request == nil {
		return errors.New("no update was requested")
	}
	previous, err := updatejob.ReadStatus(u.config.StatusPath, *request)
	if err != nil {
		// Rewritten below: it must not block the updates for ever.
		u.logf("could not read the last progress: %v", err)
	}
	if previous != nil {
		return errors.New("this request was already handled: ask for the update again in the interface")
	}
	run := &domain.UpdateRun{
		Request: *request, From: u.config.Version, State: domain.UpdateRunning, StartedAt: u.now().UTC(),
	}
	err = u.update(ctx, run)
	finished := u.now().UTC()
	run.FinishedAt = &finished
	run.State = domain.UpdateSucceeded
	if err != nil {
		run.State, run.Failure, run.Message = domain.UpdateFailed, domain.UpdateFailureInstall, err.Error()
		var known *failure
		if errors.As(err, &known) {
			run.Failure = known.cause
		}
		if ctx.Err() != nil {
			run.Failure = domain.UpdateFailureInterrupted
		}
	}
	u.save(run)
	return err
}

func (u *Updater) update(ctx context.Context, run *domain.UpdateRun) error {
	work := filepath.Join(u.config.StateDir, "work")
	if err := os.RemoveAll(work); err != nil {
		return fail(domain.UpdateFailureArchive, "clear the work directory: %w", err)
	}
	if err := os.Mkdir(work, 0o700); err != nil {
		return fail(domain.UpdateFailureArchive, "create the work directory: %w", err)
	}
	defer func() { _ = os.RemoveAll(work) }()

	u.enter(run, domain.UpdateDownload)
	files, err := u.download(ctx, run.Request.Target, work)
	if err != nil {
		return err
	}
	u.enter(run, domain.UpdateVerify)
	payload, err := u.verify(files, run.Request.Target, work)
	if err != nil {
		return err
	}
	u.enter(run, domain.UpdateBackup)
	saved, err := u.saveCurrent(ctx)
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	// From here on the installed files change: any failure puts them back.
	u.enter(run, domain.UpdateInstall)
	installCtx, cancel := context.WithTimeout(ctx, installTimeout)
	err = u.install.Install(installCtx, payload)
	cancel()
	if err != nil {
		err = fail(domain.UpdateFailureInstall, "install: %w", err)
	} else {
		u.enter(run, domain.UpdateRestart)
		if err = u.waitHealthy(ctx, run.Request.Target.String()); err != nil {
			err = fail(domain.UpdateFailureHealth, "start %s: %w", run.Request.Target, err)
		}
	}
	if err == nil {
		return nil
	}
	return errors.Join(err, u.rollBack(ctx, run, saved))
}

// rollBack restores the previous version even when systemd is stopping this
// unit: a half-installed version is worse than a longer stop.
func (u *Updater) rollBack(ctx context.Context, run *domain.UpdateRun, saved *snapshot) error {
	u.enter(run, domain.UpdateRollback)
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), rollbackTimeout)
	defer cancel()
	run.Rollback = domain.RollbackFailed
	if err := u.service.Stop(ctx); err != nil {
		return fmt.Errorf("roll back: stop the service: %w", err)
	}
	// A file that cannot be restored must not leave the service stopped.
	err := saved.restore()
	if startErr := u.service.Start(ctx); startErr != nil {
		return errors.Join(err, fmt.Errorf("roll back: start the service: %w", startErr))
	}
	if err != nil {
		return fmt.Errorf("roll back: %w", err)
	}
	if err := u.waitHealthy(ctx, u.config.Version); err != nil {
		return fmt.Errorf("roll back: start %s: %w", u.config.Version, err)
	}
	run.Rollback = domain.RollbackDone
	return nil
}

type downloaded struct{ checksums, signature, archive string }

func (u *Updater) download(ctx context.Context, target domain.Version, work string) (downloaded, error) {
	current, err := domain.ParseVersion(u.config.Version)
	if err != nil {
		return downloaded{}, fail(domain.UpdateFailureRequest, "installed version %q: %w", u.config.Version, err)
	}
	if target.Compare(current) <= 0 {
		return downloaded{}, fail(domain.UpdateFailureRequest, "%s is not newer than %s", target, current)
	}
	if len(u.keys) == 0 {
		return downloaded{}, fail(domain.UpdateFailureSignature, "%w", releasesign.ErrNoTrustedKey)
	}
	ctx, cancel := context.WithTimeout(ctx, downloadTimeout)
	defer cancel()
	latest, err := u.releases.Latest(ctx)
	if err != nil {
		return downloaded{}, fail(domain.UpdateFailureNetwork, "read the latest release: %w", err)
	}
	if latest.Version != target {
		return downloaded{}, fail(domain.UpdateFailureVersion, "the latest release is %s, not %s", latest.Version, target)
	}
	files := downloaded{
		checksums: filepath.Join(work, domain.ReleaseChecksums), signature: filepath.Join(work, domain.ReleaseSignature),
		archive: filepath.Join(work, domain.ReleaseArchive(target, u.config.Arch)),
	}
	for _, file := range []struct {
		path  string
		limit int64
	}{{files.checksums, maxChecksumsBytes}, {files.signature, maxSignatureBytes}, {files.archive, maxArchiveBytes}} {
		if err := u.downloadFile(ctx, target, file.path, file.limit); err != nil {
			cause := domain.UpdateFailureNetwork
			switch {
			case errors.Is(err, syscall.ENOSPC):
				cause = domain.UpdateFailureDisk
			case errors.Is(err, domain.ErrReleaseInvalid) && file.path == files.signature:
				// The release was published without one.
				cause = domain.UpdateFailureSignature
			case errors.Is(err, domain.ErrReleaseInvalid):
				cause = domain.UpdateFailureArchive
			}
			return downloaded{}, fail(cause, "download %s: %w", filepath.Base(file.path), err)
		}
	}
	return files, nil
}

func (u *Updater) downloadFile(ctx context.Context, target domain.Version, path string, limit int64) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	err = u.releases.Download(ctx, target, filepath.Base(path), limit, file)
	return errors.Join(err, file.Close())
}

// verify authenticates the checksums, then the archive, before opening it.
func (u *Updater) verify(files downloaded, target domain.Version, work string) (string, error) {
	checksums, err := os.ReadFile(files.checksums)
	if err != nil {
		return "", fail(domain.UpdateFailureChecksum, "read the checksums: %w", err)
	}
	signature, err := os.ReadFile(files.signature)
	if err != nil {
		return "", fail(domain.UpdateFailureSignature, "read the signature: %w", err)
	}
	if err := releasesign.Verify(u.keys, checksums, signature); err != nil {
		return "", fail(domain.UpdateFailureSignature, "%w", err)
	}
	// The signed list names the archive with its version and architecture:
	// an older signed archive cannot stand for this one.
	if err := checkSum(files.archive, checksums); err != nil {
		return "", fail(domain.UpdateFailureChecksum, "%w", err)
	}
	payload, err := extract(files.archive, work, domain.ReleaseDirectory(target, u.config.Arch))
	if errors.Is(err, syscall.ENOSPC) {
		return "", fail(domain.UpdateFailureDisk, "extract the archive: %w", err)
	}
	if err != nil {
		return "", fail(domain.UpdateFailureArchive, "extract the archive: %w", err)
	}
	return payload, nil
}

func (u *Updater) enter(run *domain.UpdateRun, stage domain.UpdateStage) {
	run.Stage = stage
	u.logf("%s -> %s: %s", run.From, run.Request.Target, stage)
	u.save(run)
}

// save keeps going without a progress file: the update matters more.
func (u *Updater) save(run *domain.UpdateRun) {
	if err := updatejob.WriteStatus(u.config.StatusPath, *run); err != nil {
		u.logf("could not write the progress: %v", err)
	}
}

// lock refuses a second updater, started by hand for example.
func (u *Updater) lock() (func(), error) {
	file, err := os.OpenFile(filepath.Join(u.config.StateDir, "lock"), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open the lock: %w", err)
	}
	if err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = file.Close()
		return nil, fmt.Errorf("another update is running: %w", err)
	}
	return func() { _ = file.Close() }, nil
}

func freeBytes(path string) (uint64, error) {
	var stat syscall.Statfs_t
	if err := syscall.Statfs(path, &stat); err != nil {
		return 0, err
	}
	return stat.Bavail * uint64(stat.Bsize), nil
}
