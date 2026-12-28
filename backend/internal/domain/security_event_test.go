package domain

import (
	"errors"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
)

func TestSecurityTextIsCleaned(t *testing.T) {
	for given, want := range map[string]string{
		"  crowdsecurity/ssh-bf ": "crowdsecurity/ssh-bf",
		"a\x00b\x1b[31mc\nd":      "a b [31mc d",
		"\u202eevil\u2066\ufeff":  "evil",
		"bad\xffutf8":             "badutf8",
	} {
		if got := CleanSecurityText(given, 100); got != want {
			t.Errorf("CleanSecurityText(%q) = %q, want %q", given, got, want)
		}
	}
	// A character is never cut in two.
	if got := CleanSecurityText(strings.Repeat("é", 10), 12); got != "éééé…" || !utf8.ValidString(got) {
		t.Errorf("bounded = %q", got)
	}
}

func TestADecisionEndsExpiredOrLifted(t *testing.T) {
	now := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
	for name, test := range map[string]struct {
		expires time.Time
		want    DecisionEnd
		at      time.Time
	}{
		"gone an hour early":    {now.Add(time.Hour), DecisionLifted, now},
		"gone at its term":      {now.Add(3 * time.Second), DecisionExpired, now.Add(3 * time.Second)},
		"gone since its term":   {now.Add(-time.Minute), DecisionExpired, now.Add(-time.Minute)},
		"gone a minute earlier": {now.Add(time.Minute), DecisionLifted, now},
	} {
		at, reason := SecurityDecision{ExpiresAt: test.expires}.EndAt(now)
		if reason != test.want || !at.Equal(test.at) {
			t.Errorf("%s = (%s, %s), want (%s, %s)", name, at, reason, test.at, test.want)
		}
	}
}

func TestSecurityEventFilterBounds(t *testing.T) {
	from := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
	for name, filter := range map[string]SecurityEventFilter{
		"limit":               {Limit: MaxSecurityEventLimit + 1},
		"negative limit":      {Limit: -1},
		"type":                {SourceType: "wazuh"},
		"severity":            {Severities: []SecuritySeverity{"urgent"}},
		"severity twice":      {Severities: []SecuritySeverity{SeverityHigh, SeverityHigh}},
		"search":              {Search: strings.Repeat("a", 101)},
		"control in a search": {Search: "a\x00b"},
		"empty period":        {From: &from, To: &from},
	} {
		if _, err := filter.Validate(); !errors.Is(err, ErrInvalidSecurityEventFilter) {
			t.Errorf("%s = %v", name, err)
		}
	}
	got, err := SecurityEventFilter{Search: " ssh "}.Validate()
	if err != nil || got.Limit != DefaultSecurityEventLimit || got.Search != "ssh" {
		t.Errorf("defaults = (%+v, %v)", got, err)
	}
}

func TestSecurityWindowsEndWithTheCurrentHour(t *testing.T) {
	now := time.Date(2026, 12, 27, 10, 42, 7, 0, time.UTC)
	for name, bars := range map[string]int{"": 24, "24h": 24, "7d": 28, "30d": 30} {
		window, err := NewSecurityWindow(name, now)
		if err != nil || window.Bars() != bars || !window.End.Equal(time.Date(2026, 12, 27, 11, 0, 0, 0, time.UTC)) {
			t.Errorf("window %q = (%+v, %v), want %d bars", name, window, err, bars)
		}
	}
	if _, err := NewSecurityWindow("1h", now); !errors.Is(err, ErrInvalidSecurityWindow) {
		t.Errorf("unknown window = %v", err)
	}
}

func TestTimelinesKeepTheSourcesApart(t *testing.T) {
	window, err := NewSecurityWindow("24h", time.Date(2026, 12, 27, 10, 42, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	first, second, unknown := uuid.New(), uuid.New(), uuid.New()
	timelines := NewSecurityTimelines(window, []uuid.UUID{first, second}, []SecurityCount{
		{SourceID: first, Bar: 23, Severity: SeverityNone, Count: 4}, {SourceID: first, Bar: 0, Severity: SeverityHigh, Count: 1},
		{SourceID: unknown, Bar: 2, Severity: SeverityHigh, Count: 9}, {SourceID: first, Bar: 24, Severity: SeverityHigh, Count: 9},
	})
	if len(timelines) != 2 || timelines[0].Total != 5 || timelines[0].Bars[23][SeverityNone] != 4 || timelines[1].Total != 0 || len(timelines[1].Bars) != 24 {
		t.Fatalf("timelines = %+v", timelines)
	}
}

func TestSeveritiesFromAMinimum(t *testing.T) {
	if got := SeverityMedium.AtLeast(); len(got) != 3 || got[2] != SeverityMedium {
		t.Errorf("from medium = %v", got)
	}
	// No severity is not a low severity.
	if got := SeverityInfo.AtLeast(); len(got) != 5 {
		t.Errorf("from info = %v", got)
	}
	if got := SeverityNone.AtLeast(); len(got) != 1 || got[0] != SeverityNone {
		t.Errorf("none = %v", got)
	}
}
