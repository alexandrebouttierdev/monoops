package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"monoops/backend/internal/domain"
	"monoops/backend/migrations"

	"github.com/google/uuid"
)

var securityAt = time.Date(2026, 12, 27, 10, 42, 0, 0, time.UTC)

func sourceAudit(action string) domain.AuditEntry {
	return domain.AuditEntry{Actor: "admin", TargetType: "security_source", TargetID: "x", Action: action, Outcome: domain.AuditSuccess}
}

func storedSource(t *testing.T, ctx context.Context, repository *SecuritySourceRepository, name string) domain.SecuritySource {
	t.Helper()
	source := domain.SecuritySource{
		ID: uuid.New(), Name: name, Type: domain.SecuritySourceCrowdSec, Enabled: true, SealedSecret: "v1.sealed",
		Settings:  domain.SecuritySourceSettings{URL: "http://127.0.0.1:8080", Access: domain.CrowdSecMachine, MachineID: "monoops", IntervalSeconds: 60},
		CreatedAt: securityAt, UpdatedAt: securityAt,
	}
	if err := repository.CreateSecuritySource(ctx, source, sourceAudit("create")); err != nil {
		t.Fatalf("CreateSecuritySource: %v", err)
	}
	return source
}

func detection(key, title, address string, at time.Time) domain.SecurityEvent {
	return domain.SecurityEvent{
		Key: key, Severity: domain.SeverityNone, Title: title, Message: title + " from " + address, Scope: "Ip", Address: address,
		OccurredAt: at, ReceivedAt: at.Add(time.Minute), Raw: `{"id":1}`,
	}
}

func ban(key, value string, expires time.Time) domain.SecurityDecision {
	return domain.SecurityDecision{Key: key, Type: "ban", Scope: "Ip", Value: value, Origin: "crowdsec", Scenario: "crowdsecurity/ssh-bf", ExpiresAt: expires}
}

func TestSecuritySourcesAreStoredChangedAndDeleted(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	database := openTestDatabase(t, ctx)
	repository, store := NewSecuritySourceRepository(database.Client()), NewSecurityEventStore(database)
	source := storedSource(t, ctx, repository, "Passerelle")
	since := securityAt.Add(time.Minute)
	state := domain.SecuritySourceState{LastSuccessAt: &securityAt, FailingSince: &since, LastError: domain.SourceErrHTTPStatus, LastErrorStatus: 500, DecisionsTruncated: true}
	if err := repository.RecordSourceState(ctx, source.Revision(), state); err != nil {
		t.Fatal(err)
	}
	got, err := repository.SecuritySource(ctx, source.ID)
	if err != nil || got.Settings != source.Settings || got.SealedSecret != "v1.sealed" || got.Status() != domain.SourceFailing ||
		got.LastErrorStatus != 500 || !got.FailingSince.Equal(since) || !got.DecisionsTruncated {
		t.Fatalf("SecuritySource = (%+v, %v)", got, err)
	}
	previous := got.Revision()
	got.Name, got.SecuritySourceState, got.UpdatedAt = "Routeur", domain.SecuritySourceState{}, securityAt.Add(1234567*time.Nanosecond)
	if err := repository.UpdateSecuritySource(ctx, got, sourceAudit("update")); err != nil {
		t.Fatal(err)
	}
	if got, err = repository.SecuritySource(ctx, source.ID); err != nil || got.Name != "Routeur" || got.Status() != domain.SourcePending || got.LastError != "" {
		t.Fatalf("after the update = (%+v, %v)", got, err)
	}
	// A collection started with the former configuration writes nothing.
	if err := repository.RecordSourceState(ctx, previous, state); err != nil {
		t.Fatal(err)
	}
	if current, err := repository.SecuritySource(ctx, source.ID); err != nil || current.Status() != domain.SourcePending {
		t.Fatalf("state written by an outdated collection: %+v, %v", current, err)
	}
	if err := store.SyncDecisions(ctx, previous, nil, true, securityAt); !errors.Is(err, domain.ErrSecuritySourceNotFound) {
		t.Fatalf("decisions of an outdated collection = %v", err)
	}
	source = got
	if _, err := store.AddSecurityEvents(ctx, source.Revision(), []domain.SecurityEvent{detection("1", "a", "203.0.113.1", securityAt)}); err != nil {
		t.Fatal(err)
	}
	if err := store.SyncDecisions(ctx, source.Revision(), []domain.SecurityDecision{ban("1", "203.0.113.1", securityAt.Add(time.Hour))}, true, securityAt); err != nil {
		t.Fatal(err)
	}
	if err := repository.DeleteSecuritySource(ctx, source.ID, sourceAudit("delete")); err != nil {
		t.Fatal(err)
	}
	for _, table := range []string{"security_events", "security_event_counts", "security_decisions"} {
		var rows int
		if err := database.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM "+table).Scan(&rows); err != nil || rows != 0 {
			t.Errorf("%s keeps %d rows of a deleted source (%v)", table, rows, err)
		}
	}
	if countAudit(t, ctx, NewAuditRepository(database.Client()), "security_source") != 3 {
		t.Error("the changes are not all audited")
	}
	for name, err := range map[string]error{
		"read":   func() error { _, err := repository.SecuritySource(ctx, source.ID); return err }(),
		"update": repository.UpdateSecuritySource(ctx, got, sourceAudit("update")),
		"delete": repository.DeleteSecuritySource(ctx, source.ID, sourceAudit("delete")),
		"events": func() error {
			_, err := store.AddSecurityEvents(ctx, source.Revision(), []domain.SecurityEvent{detection("2", "a", "", securityAt)})
			return err
		}(),
		"decisions": store.SyncDecisions(ctx, source.Revision(), nil, true, securityAt),
	} {
		if !errors.Is(err, domain.ErrSecuritySourceNotFound) {
			t.Errorf("%s of a deleted source = %v", name, err)
		}
	}
}

func TestSecuritySourcesAreLimited(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	repository := NewSecuritySourceRepository(openTestDatabase(t, ctx).Client())
	var last domain.SecuritySource
	for i := range domain.MaxSecuritySources {
		last = storedSource(t, ctx, repository, fmt.Sprintf("source %02d", i))
	}
	last.ID = uuid.New()
	if err := repository.CreateSecuritySource(ctx, last, sourceAudit("create")); !errors.Is(err, domain.ErrTooManySecuritySources) {
		t.Fatalf("one more source = %v", err)
	}
	if sources, err := repository.SecuritySources(ctx); err != nil || len(sources) != domain.MaxSecuritySources || sources[0].Name != "source 00" {
		t.Fatalf("SecuritySources = (%d, %v)", len(sources), err)
	}
}

func TestSecurityRetentionIsStored(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	database := openTestDatabase(t, ctx)
	repository := NewSecuritySourceRepository(database.Client())
	if days, err := repository.SecurityRetentionDays(ctx); err != nil || days != nil {
		t.Fatalf("default = (%v, %v), want nil", days, err)
	}
	for _, days := range []int{14, 90} {
		if err := repository.SetSecurityRetentionDays(ctx, days, sourceAudit("retention")); err != nil {
			t.Fatal(err)
		}
		if got, err := repository.SecurityRetentionDays(ctx); err != nil || got == nil || *got != days {
			t.Fatalf("SecurityRetentionDays = (%v, %v), want %d", got, err, days)
		}
	}
	// The other settings of the same row are untouched.
	if days, err := NewSettingsRepository(database).RetentionDays(ctx); err != nil || days != nil {
		t.Fatalf("metrics retention = (%v, %v)", days, err)
	}
}

func TestAnEventIsStoredAndCountedOnce(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	database := openTestDatabase(t, ctx)
	repository, store := NewSecuritySourceRepository(database.Client()), NewSecurityEventStore(database)
	first, second := storedSource(t, ctx, repository, "a"), storedSource(t, ctx, repository, "b")
	events := []domain.SecurityEvent{
		detection("1", "ssh-bf", "203.0.113.1", securityAt), detection("2", "ssh-bf", "203.0.113.2", securityAt.Add(-time.Minute)),
		detection("2", "ssh-bf", "203.0.113.2", securityAt.Add(-time.Minute)), detection("3", "http-probing", "203.0.113.1", securityAt.Add(-5*time.Hour)),
	}
	if added, err := store.AddSecurityEvents(ctx, first.Revision(), events); err != nil || added != 3 {
		t.Fatalf("first reading = (%d, %v), want 3 new events", added, err)
	}
	if added, err := store.AddSecurityEvents(ctx, first.Revision(), append(events, detection("4", "ssh-bf", "203.0.113.4", securityAt))); err != nil || added != 1 {
		t.Fatalf("second reading = (%d, %v), want 1 new event", added, err)
	}
	for key, want := range map[string]bool{"4": true, "5": false} {
		if stored, err := store.HasSecurityEvent(ctx, first.ID, key); err != nil || stored != want {
			t.Errorf("HasSecurityEvent(%s) = (%v, %v), want %v", key, stored, err, want)
		}
	}
	// The same key in another source is another event.
	if added, err := store.AddSecurityEvents(ctx, second.Revision(), events[:1]); err != nil || added != 1 {
		t.Fatalf("other source = (%d, %v), want 1", added, err)
	}
	window, err := domain.NewSecurityWindow("24h", securityAt)
	if err != nil {
		t.Fatal(err)
	}
	counts, err := store.SecurityEventCounts(ctx, window)
	if err != nil {
		t.Fatal(err)
	}
	timelines := domain.NewSecurityTimelines(window, []uuid.UUID{first.ID, second.ID}, counts)
	if timelines[0].Total != 4 || timelines[0].Bars[23][domain.SeverityNone] != 3 || timelines[0].Bars[18][domain.SeverityNone] != 1 || timelines[1].Total != 1 {
		t.Fatalf("timelines = %+v", timelines)
	}
	both := []uuid.UUID{first.ID, second.ID}
	if got, err := store.CountEventAddresses(ctx, both, window.Start, window.End); err != nil || got != 3 {
		t.Errorf("addresses = (%d, %v), want 3", got, err)
	}
	if got, err := store.CountEventAddresses(ctx, nil, window.Start, window.End); err != nil || got != 0 {
		t.Errorf("addresses of no source = (%d, %v)", got, err)
	}
	top, err := store.TopEventTitles(ctx, both, window.Start, window.End, 1)
	if err != nil || len(top) != 1 || top[0] != (domain.RankedItem{Name: "ssh-bf", Count: 4}) {
		t.Errorf("top = (%+v, %v)", top, err)
	}
}

func TestSecurityEventsAreFilteredAndPaged(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	database := openTestDatabase(t, ctx)
	repository, store := NewSecuritySourceRepository(database.Client()), NewSecurityEventStore(database)
	source := storedSource(t, ctx, repository, "a")
	count, started := 6, securityAt.Add(-10*time.Hour)
	events := make([]domain.SecurityEvent, 7)
	for i := range events {
		// Three events share each instant: the cursor must not skip any.
		events[i] = detection(fmt.Sprint(i), "ssh-bf", fmt.Sprintf("203.0.113.%d", i), securityAt.Add(-time.Duration(i/3)*time.Minute))
	}
	events[0].Title, events[0].Message, events[0].EventCount, events[0].StartedAt = "100%_sure", "", &count, &started
	events[1].Severity, events[1].Country = domain.SeverityHigh, "FR"
	if _, err := store.AddSecurityEvents(ctx, source.Revision(), events); err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	filter := domain.SecurityEventFilter{Limit: 2}
	for {
		page, err := store.SecurityEvents(ctx, filter)
		if err != nil {
			t.Fatal(err)
		}
		if len(page) == 0 {
			break
		}
		for _, event := range page {
			if seen[event.Key] || event.Raw != "" || event.SourceType != domain.SecuritySourceCrowdSec || event.SourceName != "a" {
				t.Fatalf("event %+v seen twice, or with its original JSON", event)
			}
			seen[event.Key] = true
		}
		last := page[len(page)-1]
		filter.Cursor = &domain.EventCursor{OccurredAt: last.OccurredAt, ID: last.ID}
	}
	if len(seen) != 7 {
		t.Fatalf("read %d events page by page, want 7", len(seen))
	}
	from, to := securityAt.Add(-time.Minute), securityAt
	for name, test := range map[string]struct {
		filter domain.SecurityEventFilter
		want   int
	}{
		"everything":         {domain.SecurityEventFilter{}, 7},
		"source":             {domain.SecurityEventFilter{SourceID: &source.ID}, 7},
		"other source":       {domain.SecurityEventFilter{SourceID: &uuid.UUID{}}, 0},
		"type":               {domain.SecurityEventFilter{SourceType: domain.SecuritySourceCrowdSec}, 7},
		"severity":           {domain.SecurityEventFilter{Severities: []domain.SecuritySeverity{domain.SeverityHigh, domain.SeverityCritical}}, 1},
		"address":            {domain.SecurityEventFilter{Address: "203.0.113.1"}, 1},
		"search a title":     {domain.SecurityEventFilter{Search: "SSH"}, 6},
		"search a country":   {domain.SecurityEventFilter{Search: "fr"}, 6},
		"search is literal":  {domain.SecurityEventFilter{Search: "0%_s"}, 1},
		"search a wildcard":  {domain.SecurityEventFilter{Search: "s_h"}, 0},
		"period, end not in": {domain.SecurityEventFilter{From: &from, To: &to}, 3},
	} {
		test.filter.Limit = 100
		events, err := store.SecurityEvents(ctx, test.filter)
		if err != nil || len(events) != test.want {
			t.Errorf("%s = (%d, %v), want %d", name, len(events), err, test.want)
		}
		if got, err := store.CountSecurityEvents(ctx, test.filter); err != nil || got != test.want {
			t.Errorf("%s counted = (%d, %v), want %d", name, got, err, test.want)
		}
	}
	listed, err := store.SecurityEvents(ctx, domain.SecurityEventFilter{Address: "203.0.113.0", Limit: 1})
	if err != nil || len(listed) != 1 {
		t.Fatalf("one event = (%+v, %v)", listed, err)
	}
	event, err := store.SecurityEvent(ctx, listed[0].ID)
	if err != nil || event.Raw != `{"id":1}` || *event.EventCount != 6 || !event.StartedAt.Equal(started) || !event.OccurredAt.Equal(securityAt) ||
		!event.ReceivedAt.Equal(securityAt.Add(time.Minute)) || event.SourceID != source.ID {
		t.Fatalf("SecurityEvent = (%+v, %v)", event, err)
	}
	if _, err := store.SecurityEvent(ctx, uuid.New()); !errors.Is(err, domain.ErrSecurityEventNotFound) {
		t.Fatalf("unknown event = %v", err)
	}
}

func TestDecisionsAreFollowedUntilTheirEnd(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	database := openTestDatabase(t, ctx)
	repository, store := NewSecuritySourceRepository(database.Client()), NewSecurityEventStore(database)
	source := storedSource(t, ctx, repository, "a")
	sync := func(now time.Time, decisions ...domain.SecurityDecision) {
		t.Helper()
		if err := store.SyncDecisions(ctx, source.Revision(), decisions, true, now); err != nil {
			t.Fatal(err)
		}
	}
	early, late := ban("1", "203.0.113.1", securityAt.Add(time.Minute)), ban("2", "203.0.113.1", securityAt.Add(4*time.Hour))
	third := ban("3", "198.51.100.0/24", securityAt.Add(4*time.Hour))
	third.Scope = "Range"
	sync(securityAt, early, late, third, late)
	counts, err := store.CountDecisions(ctx, []uuid.UUID{source.ID}, securityAt.Add(-time.Hour), securityAt.Add(time.Hour))
	if err != nil || counts != (domain.SecurityDecisionCounts{Active: 3, Addresses: 1, OtherTargets: 1}) {
		t.Fatalf("counts = (%+v, %v)", counts, err)
	}
	// A partial reading lifts nothing.
	if err := store.SyncDecisions(ctx, source.Revision(), []domain.SecurityDecision{early}, false, securityAt); err != nil {
		t.Fatal(err)
	}
	active, err := store.SecurityDecisions(ctx, domain.SecurityDecisionFilter{Limit: 10})
	if err != nil || len(active) != 3 || active[0].Key != "1" || active[0].SourceName != "a" || active[0].StartedAt != nil || active[0].EndedAt != nil {
		t.Fatalf("active = (%+v, %v)", active, err)
	}
	// A minute later: the first reached its term, the third was lifted, the
	// second is read one second off and does not change.
	after := securityAt.Add(61 * time.Second)
	again := late
	again.ExpiresAt = late.ExpiresAt.Add(time.Second)
	sync(after, again)
	if active, err = store.SecurityDecisions(ctx, domain.SecurityDecisionFilter{Limit: 10}); err != nil || len(active) != 1 || !active[0].ExpiresAt.Equal(late.ExpiresAt) {
		t.Fatalf("active after = (%+v, %v)", active, err)
	}
	ended, err := store.SecurityDecisions(ctx, domain.SecurityDecisionFilter{Ended: true, Limit: 10})
	if err != nil || len(ended) != 2 || ended[0].EndReason != domain.DecisionLifted || !ended[0].EndedAt.Equal(after) ||
		ended[1].EndReason != domain.DecisionExpired || !ended[1].EndedAt.Equal(early.ExpiresAt) {
		t.Fatalf("ended = (%+v, %v)", ended, err)
	}
	if counts, err = store.CountDecisions(ctx, []uuid.UUID{source.ID}, securityAt, securityAt.Add(time.Hour)); err != nil ||
		counts != (domain.SecurityDecisionCounts{Active: 1, Addresses: 1, Expired: 1, Lifted: 1}) {
		t.Fatalf("counts after = (%+v, %v)", counts, err)
	}
	// Prolonged, then back after its end: the same key is active again.
	longer := late
	longer.ExpiresAt = late.ExpiresAt.Add(time.Hour)
	sync(after, longer, third)
	page, err := store.SecurityDecisions(ctx, domain.SecurityDecisionFilter{Limit: 1})
	if err != nil || len(page) != 1 || page[0].Key != "3" {
		t.Fatalf("first page = (%+v, %v)", page, err)
	}
	page, err = store.SecurityDecisions(ctx, domain.SecurityDecisionFilter{Limit: 5, Cursor: &domain.EventCursor{OccurredAt: page[0].ExpiresAt, ID: page[0].ID}})
	if err != nil || len(page) != 1 || !page[0].ExpiresAt.Equal(longer.ExpiresAt) {
		t.Fatalf("second page = (%+v, %v)", page, err)
	}
	if found, err := store.SecurityDecisions(ctx, domain.SecurityDecisionFilter{Search: "198.51", Limit: 5}); err != nil || len(found) != 1 {
		t.Fatalf("search = (%+v, %v)", found, err)
	}
}

func TestDecisionsOfADisabledOrReplacedSourceAreNotInForce(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	database := openTestDatabase(t, ctx)
	repository, store := NewSecuritySourceRepository(database.Client()), NewSecurityEventStore(database)
	source := storedSource(t, ctx, repository, "a")
	if err := store.SyncDecisions(ctx, source.Revision(), []domain.SecurityDecision{ban("1", "a", securityAt.Add(time.Hour))}, true, securityAt); err != nil {
		t.Fatal(err)
	}
	source.Enabled = false
	if err := repository.UpdateSecuritySource(ctx, source, sourceAudit("update")); err != nil {
		t.Fatal(err)
	}
	if active, err := store.SecurityDecisions(ctx, domain.SecurityDecisionFilter{Limit: 5}); err != nil || len(active) != 0 {
		t.Fatalf("decisions of a disabled source = (%+v, %v)", active, err)
	}
	if err := store.ForgetActiveDecisions(ctx, source.ID); err != nil {
		t.Fatal(err)
	}
	if ended, err := store.SecurityDecisions(ctx, domain.SecurityDecisionFilter{Ended: true, Limit: 5}); err != nil || len(ended) != 0 {
		t.Fatalf("forgotten decisions are said to have ended: (%+v, %v)", ended, err)
	}
}

func TestSecurityEventsArePurgedByAgeAndNumber(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	database := openTestDatabase(t, ctx)
	repository, store := NewSecuritySourceRepository(database.Client()), NewSecurityEventStore(database)
	source := storedSource(t, ctx, repository, "a")
	events := make([]domain.SecurityEvent, 10)
	for i := range events {
		events[i] = detection(fmt.Sprint(i), "x", "203.0.113.1", securityAt.Add(-time.Duration(i)*24*time.Hour))
	}
	if _, err := store.AddSecurityEvents(ctx, source.Revision(), events); err != nil {
		t.Fatal(err)
	}
	if err := store.SyncDecisions(ctx, source.Revision(), []domain.SecurityDecision{ban("1", "a", securityAt.Add(-9*24*time.Hour)), ban("2", "b", securityAt.Add(time.Hour))}, true, securityAt.Add(-9*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := store.SyncDecisions(ctx, source.Revision(), []domain.SecurityDecision{ban("2", "b", securityAt.Add(time.Hour))}, true, securityAt); err != nil {
		t.Fatal(err)
	}
	before := securityAt.Add(-7*24*time.Hour - time.Hour)
	for {
		deleted, err := store.PurgeSecurityEvents(ctx, before, 5, 1)
		if err != nil {
			t.Fatal(err)
		}
		if deleted == 0 {
			break
		}
	}
	for table, want := range map[string]int{
		"security_events": 5, // the number wins over the age
		// The curve keeps the days whose events left for lack of room.
		"security_event_counts": 8,
		"security_decisions":    1,
	} {
		var rows int
		if err := database.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM "+table).Scan(&rows); err != nil || rows != want {
			t.Errorf("%s keeps %d rows, want %d (%v)", table, rows, want, err)
		}
	}
}

func TestMigration022KeepsTheChangedRulesAndTheSettings(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	path := filepath.Join(t.TempDir(), "upgrade.db")
	if err := prepareFile(path); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open(driverName, dsn(path))
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	if _, err := db.ExecContext(ctx, `CREATE TABLE schema_migrations (
		version TEXT PRIMARY KEY,
		applied_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
	)`); err != nil {
		t.Fatal(err)
	}
	files, err := migrations.Files.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range files {
		if file.Name() >= "022" {
			break
		}
		if err := applyMigration(ctx, db, file.Name()); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now().UTC()
	for _, statement := range []string{
		`UPDATE alert_rules SET enabled = 0, name = 'Disque des photos' WHERE id = '6f1c2a10-7a4e-4c4b-9a51-000000000001'`,
		`INSERT INTO alert_rules (id, name, type, severity, params, created_at, updated_at)
			VALUES ('0b9f7c52-4a0e-4d0c-8f0e-6a1f5f0f7d11', 'La mienne', 'backup', 'critical', '{"maxAgeHours":48}', ?1, ?1)`,
		`INSERT INTO app_settings (id, singleton_key, metrics_retention_days, updated_at)
			VALUES ('4c7f0f0e-3f1c-4b43-9a55-0f5b0f3c9a10', 'local', 14, ?1)`,
	} {
		if _, err := db.ExecContext(ctx, statement, now); err != nil {
			t.Fatalf("%s: %v", statement, err)
		}
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	database, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	rules, err := NewAlertRepository(database.Client()).AlertRules(ctx)
	if err != nil || len(rules) != 10 {
		t.Fatalf("rules after the upgrade = (%d, %v), want 7 kept, 2 new and mine", len(rules), err)
	}
	found := map[string]domain.AlertRule{}
	for _, rule := range rules {
		found[rule.Name] = rule
	}
	if disk, ok := found["Disque des photos"]; !ok || disk.Enabled || !disk.Default {
		t.Errorf("changed default rule = (%+v, %v)", disk, ok)
	}
	if mine, ok := found["La mienne"]; !ok || !mine.Enabled || mine.Default || mine.Params.MaxAgeHours != 48 {
		t.Errorf("own rule = (%+v, %v)", mine, ok)
	}
	if days, err := NewSettingsRepository(database).RetentionDays(ctx); err != nil || days == nil || *days != 14 {
		t.Errorf("metrics retention = (%v, %v)", days, err)
	}
	if days, err := NewSecuritySourceRepository(database.Client()).SecurityRetentionDays(ctx); err != nil || days != nil {
		t.Errorf("security retention = (%v, %v), want none chosen", days, err)
	}
}
