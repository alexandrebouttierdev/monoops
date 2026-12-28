package domain

import (
	"errors"
	"net/netip"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"
)

// Bounds of the stored security events (docs/SECURITY_MODULE.md).
const (
	DefaultSecurityRetentionDays = 30
	// MaxSecurityEvents bounds the stored events: the oldest leave first.
	MaxSecurityEvents = 100000
	// MaxSecurityRecords bounds the records of the traffic among them: the
	// alerts always keep the other half.
	MaxSecurityRecords = 50000
	// SecurityCountBucket is the width of a slice of security_event_counts.
	SecurityCountBucket       = 5 * time.Minute
	DefaultSecurityEventLimit = 50
	MaxSecurityEventLimit     = 200
	MaxSecurityRankedItems    = 10
	// RecentSecurityWindow is the "since an hour" of the summaries.
	RecentSecurityWindow = time.Hour

	MaxSecurityTitleBytes   = 200
	MaxSecurityMessageBytes = 500
	MaxSecurityFieldBytes   = 128
	MaxSecurityRawBytes     = 16 << 10
	maxSecuritySearchBytes  = 100
	maxSecurityDecisionType = 32
	// liftTolerance absorbs the rounding of the remaining time to the
	// second and the duration of a collection.
	liftTolerance = 5 * time.Second
)

var (
	ErrSecurityEventNotFound       = errors.New("security event not found")
	ErrInvalidSecurityEventFilter  = errors.New("security event filter values are out of bounds")
	ErrInvalidSecurityWindow       = errors.New("security window is invalid")
	ErrInvalidSecurityRetention    = errors.New("security retention must be between 1 and 365 days")
	ErrInvalidSecurityDecisionList = errors.New("security decision filter values are out of bounds")
)

// SecuritySeverity is the severity of an event. SeverityNone is not a low
// severity: the tool gives none (CrowdSec) and MonoOps does not invent it.
type SecuritySeverity string

const (
	SeverityCritical SecuritySeverity = "critical"
	SeverityHigh     SecuritySeverity = "high"
	SeverityMedium   SecuritySeverity = "medium"
	SeverityLow      SecuritySeverity = "low"
	SeverityInfo     SecuritySeverity = "info"
	SeverityNone     SecuritySeverity = "none"
)

// SecuritySeverities lists the severities, most severe first.
var SecuritySeverities = []SecuritySeverity{SeverityCritical, SeverityHigh, SeverityMedium, SeverityLow, SeverityInfo, SeverityNone}

// SevereSecuritySeverities are the ones the overview calls severe.
var SevereSecuritySeverities = []SecuritySeverity{SeverityCritical, SeverityHigh}

// AtLeast lists the severities from s up; SeverityNone belongs to no range
// but its own.
func (s SecuritySeverity) AtLeast() []SecuritySeverity {
	if s == SeverityNone {
		return []SecuritySeverity{SeverityNone}
	}
	index := slices.Index(SecuritySeverities, s)
	return slices.Clone(SecuritySeverities[:index+1])
}

// SecurityEventKind tells a detection from a record of the traffic.
type SecurityEventKind string

const (
	EventAlert SecurityEventKind = "alert"
	// The records Suricata writes about the traffic, kept on request.
	EventAnomaly SecurityEventKind = "anomaly"
	EventDNS     SecurityEventKind = "dns"
	EventHTTP    SecurityEventKind = "http"
	EventTLS     SecurityEventKind = "tls"
	EventFlow    SecurityEventKind = "flow"
	// EventStats is never stored as an event: the report of Suricata on
	// itself updates SecuritySourceState.Sensor.
	EventStats SecurityEventKind = "stats"
)

// SecurityEventKinds lists the kinds of stored events.
var SecurityEventKinds = []SecurityEventKind{EventAlert, EventAnomaly, EventDNS, EventHTTP, EventTLS, EventFlow}

// SecurityEvent is one detection reported by a source. An empty field was
// not given by the tool.
type SecurityEvent struct {
	ID         uuid.UUID
	SourceID   uuid.UUID
	SourceName string
	SourceType SecuritySourceType
	// Key identifies the event in its source: a second reading of the same
	// event is dropped.
	Key string
	// Kind is EventAlert, or a record of the traffic: a record is in no
	// number of alerts and fires no rule.
	Kind     SecurityEventKind
	Severity SecuritySeverity
	// Title is the scenario of a CrowdSec alert, the signature of a
	// Suricata one.
	Title   string
	Message string
	// Category is the class of the signature. SignatureID and ToolSeverity
	// are its number and its severity as Suricata gives them.
	Category     string
	SignatureID  *int64
	ToolSeverity *int
	// Scope and Address are what the event is about: an address, a range, a
	// country… For Suricata, the origin of the traffic.
	Scope   string
	Address string
	Port    *int
	// TargetAddress and TargetPort are the destination of the traffic.
	TargetAddress string
	TargetPort    *int
	// Protocol is the transport ("TCP"), AppProtocol what it carried.
	Protocol    string
	AppProtocol string
	Country     string
	ASName      string
	// Action is the measure taken by the tool: the type of the decisions
	// ("ban"), "simulation", "allowed" or "blocked" for Suricata, or empty.
	Action string
	// EventCount is the number of log lines behind the detection.
	EventCount *int
	// OccurredAt is when the tool raised the event, StartedAt when the
	// activity began.
	OccurredAt time.Time
	StartedAt  *time.Time
	ReceivedAt time.Time
	// Raw is the original JSON, cleaned and bounded.
	Raw string
}

// SecurityDecision is a measure in force in the source, or one that ended.
type SecurityDecision struct {
	ID         uuid.UUID
	SourceID   uuid.UUID
	SourceName string
	Key        string
	Type       string
	Scope      string
	Value      string
	Origin     string
	Scenario   string
	// StartedAt is nil when the access does not tell it (bouncer key).
	StartedAt *time.Time
	ExpiresAt time.Time
	EndedAt   *time.Time
	EndReason DecisionEnd
}

// DecisionEnd tells how a decision ended.
type DecisionEnd string

const (
	DecisionExpired DecisionEnd = "expired"
	// DecisionLifted: gone from the source before its term.
	DecisionLifted DecisionEnd = "lifted"
)

// EndAt tells how and when a decision that left the active list ended.
func (d SecurityDecision) EndAt(now time.Time) (time.Time, DecisionEnd) {
	if now.Before(d.ExpiresAt.Add(-liftTolerance)) {
		return now, DecisionLifted
	}
	return d.ExpiresAt, DecisionExpired
}

// SameTerm reports whether two readings give the same term.
func (d SecurityDecision) SameTerm(other time.Time) bool {
	return d.ExpiresAt.Sub(other).Abs() <= liftTolerance
}

// CleanSecurityText makes a text written by an attacker safe to store and
// to show: no control character, no direction override, bounded.
func CleanSecurityText(value string, maxBytes int) string {
	value = strings.Map(func(r rune) rune {
		switch {
		case r == utf8.RuneError, unicode.Is(unicode.Cf, r):
			return -1
		case unicode.IsControl(r), unicode.IsSpace(r):
			return ' '
		}
		return r
	}, strings.ToValidUTF8(value, ""))
	value = strings.TrimSpace(value)
	if len(value) <= maxBytes {
		return value
	}
	const ellipsis = "…"
	cut := maxBytes - len(ellipsis)
	for cut > 0 && !utf8.RuneStart(value[cut]) {
		cut--
	}
	return value[:cut] + ellipsis
}

// SecurityEventFilter selects events, most recent first. Empty fields do not
// filter; the time range is [From, To).
type SecurityEventFilter struct {
	SourceID   *uuid.UUID
	SourceType SecuritySourceType
	Kinds      []SecurityEventKind
	Severities []SecuritySeverity
	// Search is looked for in the title, the message, the category, both
	// addresses, the country and the network name.
	Search string
	// Address selects one address exactly.
	Address string
	From    *time.Time
	To      *time.Time
	Cursor  *EventCursor
	Limit   int
}

// Validate checks the bounds; a zero limit becomes the default.
func (f SecurityEventFilter) Validate() (SecurityEventFilter, error) {
	f.Search = strings.TrimSpace(f.Search)
	if f.Limit == 0 {
		f.Limit = DefaultSecurityEventLimit
	}
	switch {
	case f.Limit < 1 || f.Limit > MaxSecurityEventLimit,
		f.SourceType != "" && !slices.Contains(SecuritySourceTypes, f.SourceType),
		f.Search != "" && !printable(f.Search, maxSecuritySearchBytes),
		f.Address != "" && !printable(f.Address, MaxSecurityFieldBytes),
		f.From != nil && f.To != nil && !f.From.Before(*f.To):
		return SecurityEventFilter{}, ErrInvalidSecurityEventFilter
	}
	// The addresses are stored in their short form.
	if address, err := netip.ParseAddr(f.Address); err == nil {
		f.Address = address.String()
	}
	for i, severity := range f.Severities {
		if !slices.Contains(SecuritySeverities, severity) || slices.Contains(f.Severities[:i], severity) {
			return SecurityEventFilter{}, ErrInvalidSecurityEventFilter
		}
	}
	for i, kind := range f.Kinds {
		if !slices.Contains(SecurityEventKinds, kind) || slices.Contains(f.Kinds[:i], kind) {
			return SecurityEventFilter{}, ErrInvalidSecurityEventFilter
		}
	}
	return f, nil
}

// SecurityDecisionFilter selects decisions: the active ones by term, the
// ended ones by end, most recent first.
type SecurityDecisionFilter struct {
	SourceID *uuid.UUID
	Ended    bool
	Search   string
	Cursor   *EventCursor
	Limit    int
}

// Validate checks the bounds; a zero limit becomes the default.
func (f SecurityDecisionFilter) Validate() (SecurityDecisionFilter, error) {
	f.Search = strings.TrimSpace(f.Search)
	if f.Limit == 0 {
		f.Limit = DefaultSecurityEventLimit
	}
	if f.Limit < 1 || f.Limit > MaxSecurityEventLimit || (f.Search != "" && !printable(f.Search, maxSecuritySearchBytes)) {
		return SecurityDecisionFilter{}, ErrInvalidSecurityDecisionList
	}
	return f, nil
}

// SecurityWindow is a period of the summaries, cut into bars. End is the end
// of the current hour, so that the last bar is the one being filled.
type SecurityWindow struct {
	Name  string
	Start time.Time
	End   time.Time
	Bar   time.Duration
}

var securityWindows = map[string]struct{ length, bar time.Duration }{
	"24h": {24 * time.Hour, time.Hour},
	"7d":  {7 * 24 * time.Hour, 6 * time.Hour},
	"30d": {30 * 24 * time.Hour, 24 * time.Hour},
}

// NewSecurityWindow returns the period named 24h, 7d or 30d; an empty name
// is 24h.
func NewSecurityWindow(name string, now time.Time) (SecurityWindow, error) {
	if name == "" {
		name = "24h"
	}
	window, ok := securityWindows[name]
	if !ok {
		return SecurityWindow{}, ErrInvalidSecurityWindow
	}
	end := now.UTC().Truncate(time.Hour).Add(time.Hour)
	return SecurityWindow{Name: name, Start: end.Add(-window.length), End: end, Bar: window.bar}, nil
}

// Bars is the number of bars of the window.
func (w SecurityWindow) Bars() int { return int(w.End.Sub(w.Start) / w.Bar) }

// SecurityCount is a number of events of a bar.
type SecurityCount struct {
	SourceID uuid.UUID
	Bar      int
	Severity SecuritySeverity
	Count    int
}

// RankedItem is a value and how many events hold it.
type RankedItem struct {
	Name  string
	Count int
}

// SecurityTimeline is the events of one source, bar by bar.
type SecurityTimeline struct {
	SourceID uuid.UUID
	Total    int
	// Bars holds, for each bar of the window, the events by severity.
	Bars []map[SecuritySeverity]int
}

// Severities sums the bars.
func (t SecurityTimeline) Severities() map[SecuritySeverity]int {
	totals := map[SecuritySeverity]int{}
	for _, bar := range t.Bars {
		for severity, count := range bar {
			totals[severity] += count
		}
	}
	return totals
}

// NewSecurityTimelines spreads the counts over the bars of the window, for
// each of the sources, in their order.
func NewSecurityTimelines(window SecurityWindow, sources []uuid.UUID, counts []SecurityCount) []SecurityTimeline {
	timelines := make([]SecurityTimeline, len(sources))
	index := map[uuid.UUID]int{}
	for i, id := range sources {
		timelines[i] = SecurityTimeline{SourceID: id, Bars: make([]map[SecuritySeverity]int, window.Bars())}
		for bar := range timelines[i].Bars {
			timelines[i].Bars[bar] = map[SecuritySeverity]int{}
		}
		index[id] = i
	}
	for _, count := range counts {
		i, ok := index[count.SourceID]
		if !ok || count.Bar < 0 || count.Bar >= window.Bars() {
			continue
		}
		timelines[i].Bars[count.Bar][count.Severity] += count.Count
		timelines[i].Total += count.Count
	}
	return timelines
}

// CrowdSecSummary counts what the CrowdSec sources reported. Alerts,
// decisions and addresses are three different numbers, never added up.
type CrowdSecSummary struct {
	// Alerts is nil until a source that gives its alerts was read: a
	// bouncer key does not, and nothing read is not zero.
	Alerts *CrowdSecAlertCounts
	// Decisions is nil until a source was read.
	Decisions *SecurityDecisionCounts
	Scenarios []RankedItem
}

// CrowdSecAlertCounts counts the alerts of a window.
type CrowdSecAlertCounts struct {
	Total int
	// Recent counts the ones raised for less than RecentSecurityWindow.
	Recent int
	// Addresses counts the distinct addresses reported.
	Addresses int
}

// SecurityDecisionCounts counts the decisions in force, and the ones ended
// during a window.
type SecurityDecisionCounts struct {
	Active int
	// Addresses counts the distinct addresses under a decision,
	// OtherTargets the distinct ranges, countries and networks.
	Addresses, OtherTargets int
	Expired, Lifted         int
	// Truncated: a source holds more decisions than what is read.
	Truncated bool
}

// ValidateSecurityRetention checks a retention in days.
func ValidateSecurityRetention(days int) error {
	if days < MinRetentionDays || days > MaxRetentionDays {
		return ErrInvalidSecurityRetention
	}
	return nil
}

// Clean bounds the texts of a decision; false drops one that names
// nothing.
func (d SecurityDecision) Clean() (SecurityDecision, bool) {
	d.Type = strings.ToLower(CleanSecurityText(d.Type, maxSecurityDecisionType))
	d.Scope = CleanSecurityText(d.Scope, MaxSecurityFieldBytes)
	d.Value = CleanSecurityText(d.Value, MaxSecurityFieldBytes)
	d.Origin = CleanSecurityText(d.Origin, MaxSecurityFieldBytes)
	d.Scenario = CleanSecurityText(d.Scenario, MaxSecurityTitleBytes)
	return d, d.Type != "" && d.Value != ""
}
