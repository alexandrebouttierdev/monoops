package usecase

import (
	"context"
	"errors"
	"time"

	"monoops/backend/internal/domain"

	"go.uber.org/zap"
)

const (
	// intakeRate bounds the events written each second for a source: a file
	// waits for its turn, a syslog port counts what does not fit.
	intakeRate = 200
	// intakePause spaces the intakes, however small: messages come one by
	// one, and a large file is caught up with without taking a processor.
	intakePause = 250 * time.Millisecond
	// intakeRecordInterval spaces the writes of an unchanged state.
	intakeRecordInterval = 30 * time.Second
	intakeRetry          = 5 * time.Second
	intakeStoreTimeout   = 5 * time.Second
	refusedLogInterval   = time.Minute
)

// suricataFollower stores what one Suricata source receives.
type suricataFollower struct {
	usecase *SecuritySourceUsecase
	source  domain.SecuritySource
	logger  *zap.Logger
	state   domain.SecuritySourceState

	recordedAt time.Time
	refused    int
	refusedAt  time.Time
}

// followSuricata reads a Suricata source until ctx is cancelled.
func (u *SecuritySourceUsecase) followSuricata(ctx context.Context, logger *zap.Logger, source domain.SecuritySource, secret string) {
	f := &suricataFollower{usecase: u, source: source, logger: logger, state: source.SecuritySourceState}
	input, err := u.suricata.Open(source, secret)
	if err != nil {
		// Refused by manager.yaml, read at start only: nothing to try again.
		f.fail(ctx, err)
		return
	}
	defer input.Close()
	failures := 0
	for {
		intake, err := input.Next(ctx)
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			failures++
			f.fail(ctx, err)
			if !pause(ctx, sourceDelay(intakeRetry, failures)) {
				return
			}
			continue
		}
		failures = 0
		if !f.store(ctx, intake) {
			return // stopped, changed or deleted: reconcile takes over
		}
		f.succeed(ctx, intake)
		if !pause(ctx, max(intakePause, time.Duration(len(intake.Events))*time.Second/intakeRate)) {
			return
		}
	}
}

// store writes an intake, as many times as needed: the input already went
// on. An intake taken is written even while MonoOps stops. False ends the
// collection.
func (f *suricataFollower) store(ctx context.Context, intake domain.SecurityIntake) bool {
	if len(intake.Events) == 0 && intake.Counts == (domain.IntakeCounts{}) && intake.Position == "" {
		return true
	}
	for failed := false; ; failed = true {
		err := f.write(ctx, intake)
		switch {
		case err == nil:
			return true
		case errors.Is(err, domain.ErrSecuritySourceNotFound):
			return false
		case !failed:
			// Not a failure of the source.
			f.logger.Warn("could not store what a security source reported", zap.Error(err))
		}
		if !pause(ctx, intakeRetry) {
			return false
		}
	}
}

func (f *suricataFollower) write(ctx context.Context, intake domain.SecurityIntake) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), intakeStoreTimeout)
	defer cancel()
	now := f.usecase.now().UTC()
	if len(intake.Events) > 0 {
		days, err := f.usecase.RetentionDays(ctx)
		if err != nil {
			return err
		}
		// An event past the retention would be purged within the hour.
		oldest, kept := now.AddDate(0, 0, -days), make([]domain.SecurityEvent, 0, len(intake.Events))
		for _, event := range intake.Events {
			if !event.OccurredAt.Before(oldest) {
				kept = append(kept, event)
			}
		}
		intake.Events = kept
	}
	_, err := f.usecase.store.AddSecurityIntake(ctx, f.source.Revision(), intake, now)
	return err
}

// succeed updates the state after an intake, and writes it when it tells
// something new or is getting old.
func (f *suricataFollower) succeed(ctx context.Context, intake domain.SecurityIntake) {
	now := f.usecase.now().UTC()
	if f.state.FailingSince != nil {
		f.logger.Info("a security source answers again")
	}
	next := f.state.Succeeded(false, now)
	if !intake.UpToDate {
		// More is waiting: the end of the file was not reached.
		next.LastSuccessAt = f.state.LastSuccessAt
	}
	if intake.Counts.Received > 0 {
		next.LastReceivedAt = &now
	}
	if intake.Sensor != nil {
		next.Sensor = intake.Sensor
	}
	changed := f.state.FailingSince != nil || (f.state.LastSuccessAt == nil) != (next.LastSuccessAt == nil) ||
		(f.state.LastReceivedAt == nil) != (next.LastReceivedAt == nil)
	f.state = next
	if changed || now.Sub(f.recordedAt) >= intakeRecordInterval {
		f.recordedAt = now
		f.usecase.record(ctx, f.logger, f.source, f.state)
	}
	f.logRefused(intake, now)
}

// logRefused names a sender that is not allowed, at most once a minute: it
// may be a wrong setting, or someone trying.
func (f *suricataFollower) logRefused(intake domain.SecurityIntake, now time.Time) {
	f.refused += intake.Counts.Refused
	if intake.Counts.Refused == 0 || now.Sub(f.refusedAt) < refusedLogInterval {
		return
	}
	f.logger.Warn("a security source refused a sender", zap.String("sender", intake.RefusedFrom), zap.Int("refused", f.refused))
	f.refused, f.refusedAt = 0, now
}

func (f *suricataFollower) fail(ctx context.Context, err error) {
	failure := &domain.SourceError{Code: domain.SourceErrInvalidAnswer}
	if !errors.As(err, &failure) {
		f.logger.Warn("a security source cannot be used", zap.Error(err))
	}
	if f.state.FailingSince == nil || f.state.LastError != failure.Code {
		f.logger.Warn("a security source cannot be read", zap.String("code", string(failure.Code)))
	}
	f.state = f.state.Failed(failure, f.usecase.now().UTC())
	f.usecase.record(ctx, f.logger, f.source, f.state)
}
