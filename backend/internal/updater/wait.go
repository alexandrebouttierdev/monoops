package updater

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// waits bounds the start of a version.
type waits struct {
	poll time.Duration
	// answer is how long the Manager may take to answer: the migrations of
	// the database run before it listens.
	answer time.Duration
	// database is how long it may then take to report a working database.
	database time.Duration
	// restarts is how many failed starts tell that it never will.
	restarts int
}

var defaultWaits = waits{poll: time.Second, answer: 5 * time.Minute, database: time.Minute, restarts: 3}

// waitHealthy waits for the given version to answer with a working
// database. An answer alone proves nothing: the Manager also answers when
// its database cannot be opened.
func (u *Updater) waitHealthy(ctx context.Context, version string) error {
	started := u.now()
	var answered time.Time
	last := errors.New("no answer")
	for {
		health, err := u.health.Probe(ctx)
		switch {
		case err != nil:
			last = err
		case health.Version != version:
			last = fmt.Errorf("version %q answers", health.Version)
		case health.Database == "ok":
			return nil
		default:
			if answered.IsZero() {
				answered = u.now()
			}
			last = fmt.Errorf("the database is %q", health.Database)
		}
		state, err := u.service.State(ctx)
		if err == nil && (state.Failed || state.Restarts >= u.waits.restarts) {
			return fmt.Errorf("the service keeps failing (%d restarts): %w", state.Restarts, last)
		}
		now := u.now()
		if (!answered.IsZero() && now.Sub(answered) > u.waits.database) || now.Sub(started) > u.waits.answer {
			return fmt.Errorf("not ready in time: %w", last)
		}
		select {
		case <-ctx.Done():
			return errors.Join(ctx.Err(), last)
		case <-time.After(u.waits.poll):
		}
	}
}
