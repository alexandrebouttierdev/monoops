package ports

import (
	"context"

	"monoops/backend/internal/domain"
)

// ReleaseSource reads the published releases of MonoOps.
type ReleaseSource interface {
	// Latest returns the latest stable release. Its failures wrap
	// domain.ErrReleaseUnreachable, ErrReleaseRateLimited or
	// ErrReleaseInvalid.
	Latest(ctx context.Context) (domain.Release, error)
}

// UpdateRunner hands an update to the privileged unit and reads its
// progress. The Manager replaces none of its own files.
type UpdateRunner interface {
	// Availability tells whether the unit can be started.
	Availability(ctx context.Context) domain.UpdaterReason
	// LastRun returns the last requested update, or nil.
	LastRun(ctx context.Context) (*domain.UpdateRun, error)
	// Start stores the request and starts the unit without waiting for its
	// end: the unit restarts the Manager. Its failures wrap
	// domain.ErrUpdateNotAllowed or domain.ErrUpdaterUnavailable.
	Start(ctx context.Context, request domain.UpdateRequest) error
}

// ActivityProbe reports whether an operation that a restart of the Manager
// would interrupt is running.
type ActivityProbe interface {
	Busy() bool
}
