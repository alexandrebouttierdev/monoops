package usecase

import (
	"context"
	"slices"
	"time"

	"monoops/backend/internal/domain"
	"monoops/backend/internal/ports"

	"github.com/google/uuid"
)

const (
	// overviewEvents is the number of events shown by the overview, and
	// seriousEvents the critical and high ones among a period.
	overviewEvents = 6
	seriousEvents  = 3
	// suricataEvents is the number of last alerts on the Suricata page.
	suricataEvents = 5
)

// alertsOnly leaves the records of the traffic out.
var alertsOnly = []domain.SecurityEventKind{domain.EventAlert}

// SecurityEventUsecase reads what the security sources reported. Nothing it
// returns holds a secret; the addresses of the sources are for the
// administrators, which the HTTP layer enforces.
type SecurityEventUsecase struct {
	repo  ports.SecuritySourceRepository
	store ports.SecurityEventStore
	now   func() time.Time
}

func NewSecurityEventUsecase(repo ports.SecuritySourceRepository, store ports.SecurityEventStore) *SecurityEventUsecase {
	return &SecurityEventUsecase{repo: repo, store: store, now: time.Now}
}

// SecurityOverview sums up a period. Sources lists every source; Timelines
// only the ones whose events are known: a source never read, or whose
// access does not give its events, has none rather than zero.
type SecurityOverview struct {
	Window    domain.SecurityWindow
	Sources   []domain.SecuritySource
	Timelines []domain.SecurityTimeline
	// CrowdSec is nil without an enabled CrowdSec source.
	CrowdSec *domain.CrowdSecSummary
	// Suricata is nil without an enabled Suricata source.
	Suricata *domain.SuricataSummary
	Latest   []domain.SecurityEvent
	// SeriousCount counts the critical and high alerts of the period, and
	// Serious holds the last ones.
	SeriousCount int
	Serious      []domain.SecurityEvent
}

// CrowdSecOverview is the part of the overview about the CrowdSec sources.
type CrowdSecOverview struct {
	Window    domain.SecurityWindow
	Sources   []domain.SecuritySource
	Timelines []domain.SecurityTimeline
	Summary   *domain.CrowdSecSummary
}

// SuricataOverview is the part of the overview about the Suricata sources.
type SuricataOverview struct {
	Window    domain.SecurityWindow
	Sources   []domain.SecuritySource
	Timelines []domain.SecurityTimeline
	Summary   *domain.SuricataSummary
	Latest    []domain.SecurityEvent
	// Intake counts the messages of the period by source; Records the
	// records of the traffic, which are not alerts.
	Intake  map[uuid.UUID]domain.IntakeCounts
	Records map[domain.SecurityEventKind]int
}

func (u *SecurityEventUsecase) Overview(ctx context.Context, windowName string) (SecurityOverview, error) {
	now := u.now().UTC()
	window, err := domain.NewSecurityWindow(windowName, now)
	if err != nil {
		return SecurityOverview{}, err
	}
	overview := SecurityOverview{Window: window}
	if overview.Sources, err = u.repo.SecuritySources(ctx); err != nil {
		return SecurityOverview{}, err
	}
	if overview.Timelines, err = u.timelines(ctx, window, overview.Sources); err != nil {
		return SecurityOverview{}, err
	}
	if overview.CrowdSec, err = u.crowdSec(ctx, window, overview.Sources, overview.Timelines, now); err != nil {
		return SecurityOverview{}, err
	}
	if overview.Suricata, err = u.suricata(ctx, window, overview.Sources, overview.Timelines, now); err != nil {
		return SecurityOverview{}, err
	}
	for _, timeline := range overview.Timelines {
		severities := timeline.Severities()
		overview.SeriousCount += severities[domain.SeverityCritical] + severities[domain.SeverityHigh]
	}
	serious := domain.SecurityEventFilter{Kinds: alertsOnly, From: &window.Start, Limit: seriousEvents,
		Severities: []domain.SecuritySeverity{domain.SeverityCritical, domain.SeverityHigh}}
	if overview.Serious, err = u.store.SecurityEvents(ctx, serious); err != nil {
		return SecurityOverview{}, err
	}
	overview.Latest, err = u.store.SecurityEvents(ctx, domain.SecurityEventFilter{Kinds: alertsOnly, Limit: overviewEvents})
	return overview, err
}

func (u *SecurityEventUsecase) Suricata(ctx context.Context, windowName string) (SuricataOverview, error) {
	now := u.now().UTC()
	window, err := domain.NewSecurityWindow(windowName, now)
	if err != nil {
		return SuricataOverview{}, err
	}
	sources, err := u.repo.SecuritySources(ctx)
	if err != nil {
		return SuricataOverview{}, err
	}
	overview := SuricataOverview{Window: window}
	var ids []uuid.UUID
	for _, source := range sources {
		if source.Type == domain.SecuritySourceSuricata {
			overview.Sources, ids = append(overview.Sources, source), append(ids, source.ID)
		}
	}
	if overview.Timelines, err = u.timelines(ctx, window, overview.Sources); err != nil {
		return SuricataOverview{}, err
	}
	if overview.Summary, err = u.suricata(ctx, window, overview.Sources, overview.Timelines, now); err != nil {
		return SuricataOverview{}, err
	}
	if overview.Intake, err = u.store.SecurityIntakeCounts(ctx, window.Start, window.End); err != nil {
		return SuricataOverview{}, err
	}
	if overview.Records, err = u.store.CountTrafficRecords(ctx, ids, window.Start, window.End); err != nil {
		return SuricataOverview{}, err
	}
	overview.Latest, err = u.store.SecurityEvents(ctx, domain.SecurityEventFilter{SourceType: domain.SecuritySourceSuricata, Kinds: alertsOnly, Limit: suricataEvents})
	return overview, err
}

// suricata sums up the enabled Suricata sources, nil without one.
func (u *SecurityEventUsecase) suricata(ctx context.Context, window domain.SecurityWindow, sources []domain.SecuritySource, timelines []domain.SecurityTimeline, now time.Time) (*domain.SuricataSummary, error) {
	var known []uuid.UUID
	enabled := false
	for _, source := range sources {
		if source.Type != domain.SecuritySourceSuricata || !source.Enabled {
			continue
		}
		enabled = true
		if source.EventsKnown() {
			known = append(known, source.ID)
		}
	}
	if !enabled {
		return nil, nil
	}
	summary := &domain.SuricataSummary{}
	if len(known) == 0 {
		return summary, nil
	}
	alerts := &domain.SuricataAlertCounts{Severities: map[domain.SecuritySeverity]int{}}
	for _, timeline := range timelines {
		if !slices.Contains(known, timeline.SourceID) {
			continue
		}
		alerts.Total += timeline.Total
		for severity, count := range timeline.Severities() {
			alerts.Severities[severity] += count
		}
	}
	recent := now.Add(-domain.RecentSecurityWindow)
	for _, id := range known {
		count, err := u.store.CountSecurityEvents(ctx, domain.SecurityEventFilter{SourceID: &id, Kinds: alertsOnly, From: &recent})
		if err != nil {
			return nil, err
		}
		alerts.Recent += count
	}
	var err error
	if summary.Signatures, alerts.Signatures, err = u.store.TopSignatures(ctx, known, window.Start, window.End, domain.MaxSecurityRankedItems); err != nil {
		return nil, err
	}
	for _, ranking := range []struct {
		field    ports.RankedField
		items    *[]domain.RankedItem
		distinct *int
	}{
		{ports.RankedCategory, &summary.Categories, &alerts.Categories},
		{ports.RankedAddress, &summary.Addresses, &alerts.Addresses},
		{ports.RankedProtocol, &summary.Protocols, &alerts.Protocols},
	} {
		if *ranking.items, *ranking.distinct, err = u.store.TopEventValues(ctx, ranking.field, known, window.Start, window.End, domain.MaxSecurityRankedItems); err != nil {
			return nil, err
		}
	}
	if summary.LastAlertAt, err = u.store.LastAlertAt(ctx, known); err != nil {
		return nil, err
	}
	summary.Alerts = alerts
	return summary, nil
}

func (u *SecurityEventUsecase) CrowdSec(ctx context.Context, windowName string) (CrowdSecOverview, error) {
	now := u.now().UTC()
	window, err := domain.NewSecurityWindow(windowName, now)
	if err != nil {
		return CrowdSecOverview{}, err
	}
	sources, err := u.repo.SecuritySources(ctx)
	if err != nil {
		return CrowdSecOverview{}, err
	}
	overview := CrowdSecOverview{Window: window}
	for _, source := range sources {
		if source.Type == domain.SecuritySourceCrowdSec {
			overview.Sources = append(overview.Sources, source)
		}
	}
	if overview.Timelines, err = u.timelines(ctx, window, overview.Sources); err != nil {
		return CrowdSecOverview{}, err
	}
	overview.Summary, err = u.crowdSec(ctx, window, overview.Sources, overview.Timelines, now)
	return overview, err
}

// timelines gives the events of each source that was read at least once.
func (u *SecurityEventUsecase) timelines(ctx context.Context, window domain.SecurityWindow, sources []domain.SecuritySource) ([]domain.SecurityTimeline, error) {
	var read []uuid.UUID
	for _, source := range sources {
		if source.EventsKnown() {
			read = append(read, source.ID)
		}
	}
	if len(read) == 0 {
		return nil, nil
	}
	counts, err := u.store.SecurityEventCounts(ctx, window)
	if err != nil {
		return nil, err
	}
	return domain.NewSecurityTimelines(window, read, counts), nil
}

func (u *SecurityEventUsecase) crowdSec(ctx context.Context, window domain.SecurityWindow, sources []domain.SecuritySource, timelines []domain.SecurityTimeline, now time.Time) (*domain.CrowdSecSummary, error) {
	totals := map[uuid.UUID]int{}
	for _, timeline := range timelines {
		totals[timeline.SourceID] = timeline.Total
	}
	var alertSources, decisionSources []uuid.UUID
	alerts, enabled, truncated := domain.CrowdSecAlertCounts{}, false, false
	recent := now.Add(-domain.RecentSecurityWindow)
	for _, source := range sources {
		if source.Type != domain.SecuritySourceCrowdSec || !source.Enabled {
			continue
		}
		enabled = true
		if source.LastSuccessAt == nil {
			continue
		}
		decisionSources = append(decisionSources, source.ID)
		truncated = truncated || source.DecisionsTruncated
		if !source.EventsKnown() {
			continue
		}
		alertSources = append(alertSources, source.ID)
		alerts.Total += totals[source.ID]
		count, err := u.store.CountSecurityEvents(ctx, domain.SecurityEventFilter{SourceID: &source.ID, From: &recent})
		if err != nil {
			return nil, err
		}
		alerts.Recent += count
	}
	if !enabled {
		return nil, nil
	}
	summary := &domain.CrowdSecSummary{}
	if len(alertSources) > 0 {
		var err error
		if alerts.Addresses, err = u.store.CountEventAddresses(ctx, alertSources, window.Start, window.End); err != nil {
			return nil, err
		}
		if summary.Scenarios, _, err = u.store.TopEventValues(ctx, ports.RankedTitle, alertSources, window.Start, window.End, domain.MaxSecurityRankedItems); err != nil {
			return nil, err
		}
		summary.Alerts = &alerts
	}
	if len(decisionSources) > 0 {
		decisions, err := u.store.CountDecisions(ctx, decisionSources, window.Start, window.End)
		if err != nil {
			return nil, err
		}
		decisions.Truncated = truncated
		summary.Decisions = &decisions
	}
	return summary, nil
}

// Events returns a page of events, most recent first, and the cursor of the
// next one, nil at the end.
func (u *SecurityEventUsecase) Events(ctx context.Context, filter domain.SecurityEventFilter) ([]domain.SecurityEvent, *domain.EventCursor, error) {
	filter, err := filter.Validate()
	if err != nil {
		return nil, nil, err
	}
	limit := filter.Limit
	filter.Limit++
	events, err := u.store.SecurityEvents(ctx, filter)
	if err != nil || len(events) <= limit {
		return events, nil, err
	}
	last := events[limit-1]
	return events[:limit], &domain.EventCursor{OccurredAt: last.OccurredAt, ID: last.ID}, nil
}

func (u *SecurityEventUsecase) Event(ctx context.Context, id uuid.UUID) (domain.SecurityEvent, error) {
	return u.store.SecurityEvent(ctx, id)
}

// Decisions returns a page of decisions and the cursor of the next one, nil
// at the end.
func (u *SecurityEventUsecase) Decisions(ctx context.Context, filter domain.SecurityDecisionFilter) ([]domain.SecurityDecision, *domain.EventCursor, error) {
	filter, err := filter.Validate()
	if err != nil {
		return nil, nil, err
	}
	limit := filter.Limit
	filter.Limit++
	decisions, err := u.store.SecurityDecisions(ctx, filter)
	if err != nil || len(decisions) <= limit {
		return decisions, nil, err
	}
	last := decisions[limit-1]
	next := &domain.EventCursor{OccurredAt: last.ExpiresAt, ID: last.ID}
	if last.EndedAt != nil {
		next.OccurredAt = *last.EndedAt
	}
	return decisions[:limit], next, nil
}

// SecurityAlertStatus gives the alert engine the sources and, for each
// security events rule, the events it counts.
func (u *SecurityEventUsecase) SecurityAlertStatus(ctx context.Context, rules []domain.AlertRule, now time.Time) ([]domain.SecuritySource, map[uuid.UUID]int, error) {
	sources, err := u.repo.SecuritySources(ctx)
	if err != nil {
		return nil, nil, err
	}
	counts := map[uuid.UUID]int{}
	for _, rule := range rules {
		if !rule.CountsSecurityEvents(sources) {
			continue
		}
		if counts[rule.ID], err = u.store.CountSecurityEvents(ctx, rule.Params.SecurityEventFilter(now)); err != nil {
			return nil, nil, err
		}
	}
	return sources, counts, nil
}
