package ports

import (
	"context"
	"time"

	"monoops/backend/internal/domain"

	"github.com/google/uuid"
)

// SecuritySourceRepository stores the configured security sources and the
// outcome of their collections. Every change made by a user commits with its
// audit entry.
type SecuritySourceRepository interface {
	// SecuritySources returns the sources by name.
	SecuritySources(ctx context.Context) ([]domain.SecuritySource, error)
	SecuritySource(ctx context.Context, id uuid.UUID) (domain.SecuritySource, error)
	// CreateSecuritySource fails with domain.ErrTooManySecuritySources
	// beyond domain.MaxSecuritySources.
	CreateSecuritySource(ctx context.Context, source domain.SecuritySource, audit domain.AuditEntry) error
	// UpdateSecuritySource replaces the configuration, the sealed secret and
	// the state of the collections.
	UpdateSecuritySource(ctx context.Context, source domain.SecuritySource, audit domain.AuditEntry) error
	// DeleteSecuritySource deletes the source with its events, counts and
	// decisions.
	DeleteSecuritySource(ctx context.Context, id uuid.UUID, audit domain.AuditEntry) error
	// RecordSourceState stores the outcome of a collection; a source changed
	// or deleted since revision is ignored.
	RecordSourceState(ctx context.Context, revision domain.SourceRevision, state domain.SecuritySourceState) error
	// SecurityRetentionDays is nil until a retention is chosen.
	SecurityRetentionDays(ctx context.Context) (*int, error)
	SetSecurityRetentionDays(ctx context.Context, days int, audit domain.AuditEntry) error
}

// SecurityEventStore stores what the sources report. The writes of a
// collection fail with domain.ErrSecuritySourceNotFound when the source was
// changed or deleted since revision.
type SecurityEventStore interface {
	// AddSecurityEvents stores the events not known yet, counts them by
	// 5-minute bucket and returns how many were new.
	AddSecurityEvents(ctx context.Context, revision domain.SourceRevision, events []domain.SecurityEvent) (int, error)
	// HasSecurityEvent reports whether an event of the source is stored.
	HasSecurityEvent(ctx context.Context, sourceID uuid.UUID, key string) (bool, error)
	// SyncDecisions makes decisions the active ones of the source: the new
	// ones are added, the ones gone are ended as expired or lifted. When
	// decisions is not complete, a missing one may still be in force: it
	// only ends with its term.
	SyncDecisions(ctx context.Context, revision domain.SourceRevision, decisions []domain.SecurityDecision, complete bool, now time.Time) error
	// ForgetActiveDecisions drops the decisions in force of a source that
	// now reads another CrowdSec: they did not end there.
	ForgetActiveDecisions(ctx context.Context, sourceID uuid.UUID) error

	// SecurityEvents returns the events, most recent first, without their
	// original JSON.
	SecurityEvents(ctx context.Context, filter domain.SecurityEventFilter) ([]domain.SecurityEvent, error)
	SecurityEvent(ctx context.Context, id uuid.UUID) (domain.SecurityEvent, error)
	// SecurityDecisions returns the active decisions by term, soonest
	// first, or the ended ones, most recent first.
	SecurityDecisions(ctx context.Context, filter domain.SecurityDecisionFilter) ([]domain.SecurityDecision, error)

	// SecurityEventCounts counts the events of the window by source, bar
	// and severity.
	SecurityEventCounts(ctx context.Context, window domain.SecurityWindow) ([]domain.SecurityCount, error)
	// CountSecurityEvents counts the stored events matching the filter,
	// whatever its limit and cursor.
	CountSecurityEvents(ctx context.Context, filter domain.SecurityEventFilter) (int, error)
	// CountEventAddresses counts the distinct addresses of a period.
	CountEventAddresses(ctx context.Context, sources []uuid.UUID, from, to time.Time) (int, error)
	// TopEventTitles ranks the titles of a period, most frequent first.
	TopEventTitles(ctx context.Context, sources []uuid.UUID, from, to time.Time, limit int) ([]domain.RankedItem, error)
	// CountDecisions counts the active decisions, and the ones ended in
	// [from, to).
	CountDecisions(ctx context.Context, sources []uuid.UUID, from, to time.Time) (domain.SecurityDecisionCounts, error)

	// PurgeSecurityEvents deletes at most limit rows of each table older
	// than before, and the oldest events beyond keep; it returns how many
	// rows were deleted.
	PurgeSecurityEvents(ctx context.Context, before time.Time, keep, limit int) (int, error)
}

// CrowdSecGateway opens a session on a CrowdSec Local API.
type CrowdSecGateway interface {
	Open(source domain.SecuritySource, secret string) (CrowdSecSession, error)
}

// CrowdSecSession reads one Local API. It only reads: apart from the login,
// every request is a GET. Its failures are *domain.SourceError. It is used
// by one goroutine at a time.
type CrowdSecSession interface {
	// Alerts returns the limit alerts created last, newest first, without
	// the community lists.
	Alerts(ctx context.Context, limit int) ([]domain.SecurityEvent, error)
	// ActiveDecisions returns the decisions in force, without the community
	// lists; truncated tells that the source holds more.
	ActiveDecisions(ctx context.Context) (decisions []domain.SecurityDecision, truncated bool, err error)
	// Test checks the address, the certificate, the authentication and the
	// reading, one after the other.
	Test(ctx context.Context) domain.SourceTest
	Close()
}
