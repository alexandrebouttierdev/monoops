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
	// the state of the collections. An empty position starts the reading of
	// a file again; another one leaves what the collection wrote.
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
	// AddSecurityIntake stores in one transaction what an input of Suricata
	// received: its events like AddSecurityEvents, the counts of its
	// messages at now, and the position the reading goes on from.
	AddSecurityIntake(ctx context.Context, revision domain.SourceRevision, intake domain.SecurityIntake, now time.Time) (int, error)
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
	// TopEventValues ranks the values of a field among the alerts of a
	// period, most frequent first, and counts the distinct ones.
	TopEventValues(ctx context.Context, field RankedField, sources []uuid.UUID, from, to time.Time, limit int) (items []domain.RankedItem, distinct int, err error)
	// TopSignatures ranks the signatures of a period and counts them.
	TopSignatures(ctx context.Context, sources []uuid.UUID, from, to time.Time, limit int) (signatures []domain.RankedSignature, distinct int, err error)
	// LastAlertAt is nil without any stored alert.
	LastAlertAt(ctx context.Context, sources []uuid.UUID) (*time.Time, error)
	// CountTrafficRecords counts the stored records of a period by kind.
	CountTrafficRecords(ctx context.Context, sources []uuid.UUID, from, to time.Time) (map[domain.SecurityEventKind]int, error)
	// SecurityIntakeCounts sums the messages received by each source.
	SecurityIntakeCounts(ctx context.Context, from, to time.Time) (map[uuid.UUID]domain.IntakeCounts, error)
	// CountDecisions counts the active decisions, and the ones ended in
	// [from, to).
	CountDecisions(ctx context.Context, sources []uuid.UUID, from, to time.Time) (domain.SecurityDecisionCounts, error)

	// PurgeSecurityEvents deletes at most limit rows of each table older
	// than before, the oldest records of the traffic beyond keepRecords and
	// the oldest events beyond keep; it returns how many rows were deleted.
	PurgeSecurityEvents(ctx context.Context, before time.Time, keep, keepRecords, limit int) (int, error)
}

// RankedField is a field of the events that TopEventValues ranks.
type RankedField string

const (
	RankedTitle    RankedField = "title"
	RankedCategory RankedField = "category"
	RankedAddress  RankedField = "address"
	RankedProtocol RankedField = "protocol"
)

// SuricataGateway opens the inputs of the Suricata sources: a file of this
// machine or a syslog port. Its failures are *domain.SourceError.
type SuricataGateway interface {
	// Open prepares the input of a source, and fails when this machine does
	// not allow it; the file or the port is opened by the first Next. The
	// reading of a file goes on from source.Position.
	Open(source domain.SecuritySource, secret string) (SuricataInput, error)
	// Test checks the input step by step and stores nothing.
	Test(ctx context.Context, source domain.SecuritySource, secret string) domain.SourceTest
	// PathAllowed reports whether a file is in the directories the machine
	// administrator opened to MonoOps.
	PathAllowed(path string) bool
	// Directories lists them; SyslogEnabled reports whether ports may be
	// opened.
	Directories() []string
	SyslogEnabled() bool
	// NewCertificate creates a self-signed certificate for a name or an
	// address of this machine, and its private key, both in PEM.
	NewCertificate(name string) (certificate, key string, err error)
}

// SuricataInput delivers what a source receives. It is used by one goroutine
// at a time.
type SuricataInput interface {
	// Next waits a few seconds at most for something to read; an intake
	// without any event nor count tells that the input is alive. The next
	// call goes on after it, stored or not. After an error, the next call
	// opens the file or the port again.
	Next(ctx context.Context) (domain.SecurityIntake, error)
	Close()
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
