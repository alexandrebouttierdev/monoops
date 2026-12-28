package sqlite

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"monoops/backend/internal/domain"
	"monoops/backend/internal/ports"

	"github.com/google/uuid"
)

// Storage of what the security sources report (migrations 022 and 023). Like the
// metrics, it is written in SQL: Ent expresses neither the insertion that
// skips a known event nor the counts. Times are Unix milliseconds, bucket
// starts Unix seconds.

const securityBucketSeconds = int64(domain.SecurityCountBucket / time.Second)

var _ ports.SecurityEventStore = (*SecurityEventStore)(nil)

type SecurityEventStore struct {
	db *sql.DB
}

func NewSecurityEventStore(database *Database) *SecurityEventStore {
	return &SecurityEventStore{db: database.db}
}

// inSourceTx runs fn in a transaction, once the source is known to have the
// configuration of the collection: it may have been changed or deleted
// meanwhile.
func (s *SecurityEventStore) inSourceTx(ctx context.Context, revision domain.SourceRevision, fn func(tx *sql.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin security transaction: %w", err)
	}
	var current bool
	err = tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM security_sources WHERE id = ? AND updated_at = ?)`,
		revision.ID.String(), revision.UpdatedAt.UTC()).Scan(&current)
	switch {
	case err != nil:
		err = fmt.Errorf("read security source: %w", err)
	case !current:
		err = domain.ErrSecuritySourceNotFound
	default:
		err = fn(tx)
	}
	if err != nil {
		_ = tx.Rollback()
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit security transaction: %w", err)
	}
	return nil
}

func (s *SecurityEventStore) AddSecurityEvents(ctx context.Context, revision domain.SourceRevision, events []domain.SecurityEvent) (int, error) {
	if len(events) == 0 {
		return 0, nil
	}
	added := 0
	err := s.inSourceTx(ctx, revision, func(tx *sql.Tx) (err error) {
		added, err = addEvents(ctx, tx, revision.ID, events)
		return err
	})
	if err != nil {
		return 0, err
	}
	return added, nil
}

func (s *SecurityEventStore) AddSecurityIntake(ctx context.Context, revision domain.SourceRevision, intake domain.SecurityIntake, now time.Time) (int, error) {
	added := 0
	err := s.inSourceTx(ctx, revision, func(tx *sql.Tx) (err error) {
		if len(intake.Events) > 0 {
			if added, err = addEvents(ctx, tx, revision.ID, intake.Events); err != nil {
				return err
			}
		}
		if counts := intake.Counts; counts != (domain.IntakeCounts{}) {
			if _, err := tx.ExecContext(ctx, `INSERT INTO security_intake_counts (source_id, bucket_start, received, unreadable, dropped, refused)
				VALUES (?, ?, ?, ?, ?, ?)
				ON CONFLICT (source_id, bucket_start) DO UPDATE SET received = received + excluded.received,
					unreadable = unreadable + excluded.unreadable, dropped = dropped + excluded.dropped, refused = refused + excluded.refused`,
				revision.ID.String(), bucketStart(now), counts.Received, counts.Unreadable, counts.Dropped, counts.Refused); err != nil {
				return fmt.Errorf("count security messages: %w", err)
			}
		}
		if intake.Position != "" {
			if _, err := tx.ExecContext(ctx, `UPDATE security_sources SET position = ? WHERE id = ?`, intake.Position, revision.ID.String()); err != nil {
				return fmt.Errorf("write security source position: %w", err)
			}
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return added, nil
}

// bucketStart is the 5-minute bucket of a time, in Unix seconds.
func bucketStart(at time.Time) int64 {
	second := at.Unix()
	return second - second%securityBucketSeconds
}

// addEvents stores the events not known yet and counts the alerts among
// them; the records of the traffic are in no count of alerts.
func addEvents(ctx context.Context, tx *sql.Tx, sourceID uuid.UUID, events []domain.SecurityEvent) (int, error) {
	insert, err := tx.PrepareContext(ctx, `INSERT INTO security_events
		(id, source_id, event_key, kind, severity, title, message, category, signature_id, tool_severity, scope, address, port,
		 target_address, target_port, protocol, app_protocol, country, as_name, action, event_count,
		 occurred_at, started_at, received_at, raw)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (source_id, event_key) DO NOTHING`)
	if err != nil {
		return 0, fmt.Errorf("prepare security events: %w", err)
	}
	defer func() { _ = insert.Close() }()
	type bucket struct {
		start    int64
		severity domain.SecuritySeverity
	}
	added, counts := 0, map[bucket]int{}
	for _, event := range events {
		kind := cmp.Or(event.Kind, domain.EventAlert)
		result, err := insert.ExecContext(ctx, uuid.New().String(), sourceID.String(), event.Key, string(kind), string(event.Severity),
			event.Title, event.Message, event.Category, event.SignatureID, event.ToolSeverity, event.Scope, event.Address, event.Port,
			event.TargetAddress, event.TargetPort, event.Protocol, event.AppProtocol, event.Country, event.ASName, event.Action, event.EventCount,
			millis(event.OccurredAt), optionalMillis(event.StartedAt), millis(event.ReceivedAt), event.Raw)
		if err != nil {
			return 0, fmt.Errorf("write security event: %w", err)
		}
		inserted, err := result.RowsAffected()
		if err != nil {
			return 0, fmt.Errorf("write security event: %w", err)
		}
		if inserted == 0 {
			continue
		}
		added++
		if kind == domain.EventAlert {
			counts[bucket{start: bucketStart(event.OccurredAt), severity: event.Severity}]++
		}
	}
	for key, count := range counts {
		if _, err := tx.ExecContext(ctx, `INSERT INTO security_event_counts (source_id, bucket_start, severity, event_count)
			VALUES (?, ?, ?, ?)
			ON CONFLICT (source_id, bucket_start, severity) DO UPDATE SET event_count = event_count + excluded.event_count`,
			sourceID.String(), key.start, string(key.severity), count); err != nil {
			return 0, fmt.Errorf("count security events: %w", err)
		}
	}
	return added, nil
}

func (s *SecurityEventStore) HasSecurityEvent(ctx context.Context, sourceID uuid.UUID, key string) (bool, error) {
	var stored bool
	if err := s.db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM security_events WHERE source_id = ? AND event_key = ?)`,
		sourceID.String(), key).Scan(&stored); err != nil {
		return false, fmt.Errorf("look for a security event: %w", err)
	}
	return stored, nil
}

func optionalMillis(at *time.Time) any {
	if at == nil {
		return nil
	}
	return millis(*at)
}

func (s *SecurityEventStore) SyncDecisions(ctx context.Context, revision domain.SourceRevision, decisions []domain.SecurityDecision, complete bool, now time.Time) error {
	sourceID := revision.ID
	return s.inSourceTx(ctx, revision, func(tx *sql.Tx) error {
		known, err := activeDecisions(ctx, tx, sourceID)
		if err != nil {
			return err
		}
		seen := make(map[string]bool, len(decisions))
		for _, decision := range decisions {
			if seen[decision.Key] {
				continue
			}
			seen[decision.Key] = true
			current, ok := known[decision.Key]
			if !ok {
				if _, err := tx.ExecContext(ctx, `INSERT INTO security_decisions
					(id, source_id, decision_key, type, scope, value, origin, scenario, started_at, expires_at)
					VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
					uuid.New().String(), sourceID.String(), decision.Key, decision.Type, decision.Scope, decision.Value,
					decision.Origin, decision.Scenario, optionalMillis(decision.StartedAt), millis(decision.ExpiresAt)); err != nil {
					return fmt.Errorf("write security decision: %w", err)
				}
				continue
			}
			if current.SameTerm(decision.ExpiresAt) {
				continue
			}
			if _, err := tx.ExecContext(ctx, `UPDATE security_decisions SET expires_at = ? WHERE id = ?`,
				millis(decision.ExpiresAt), current.ID.String()); err != nil {
				return fmt.Errorf("update security decision: %w", err)
			}
		}
		for key, decision := range known {
			if seen[key] {
				continue
			}
			endedAt, reason := decision.EndAt(now)
			if !complete && reason == domain.DecisionLifted {
				continue
			}
			if _, err := tx.ExecContext(ctx, `UPDATE security_decisions SET ended_at = ?, end_reason = ? WHERE id = ?`,
				millis(endedAt), string(reason), decision.ID.String()); err != nil {
				return fmt.Errorf("end security decision: %w", err)
			}
		}
		return nil
	})
}

func (s *SecurityEventStore) ForgetActiveDecisions(ctx context.Context, sourceID uuid.UUID) error {
	if _, err := s.db.ExecContext(ctx, `DELETE FROM security_decisions WHERE source_id = ? AND ended_at IS NULL`, sourceID.String()); err != nil {
		return fmt.Errorf("forget security decisions: %w", err)
	}
	return nil
}

func activeDecisions(ctx context.Context, tx *sql.Tx, sourceID uuid.UUID) (map[string]domain.SecurityDecision, error) {
	rows, err := tx.QueryContext(ctx, `SELECT id, decision_key, expires_at FROM security_decisions
		WHERE source_id = ? AND ended_at IS NULL`, sourceID.String())
	if err != nil {
		return nil, fmt.Errorf("read active security decisions: %w", err)
	}
	defer func() { _ = rows.Close() }()
	known := map[string]domain.SecurityDecision{}
	for rows.Next() {
		var decision domain.SecurityDecision
		var expires int64
		if err := rows.Scan(&decision.ID, &decision.Key, &expires); err != nil {
			return nil, fmt.Errorf("read active security decision: %w", err)
		}
		decision.ExpiresAt = fromMillis(expires)
		known[decision.Key] = decision
	}
	return known, rows.Err()
}

// conditions builds a WHERE clause: the texts are constants of this file,
// the values are always bound.
type conditions struct {
	texts []string
	args  []any
}

func (c *conditions) add(text string, args ...any) {
	c.texts = append(c.texts, text)
	c.args = append(c.args, args...)
}

func (c *conditions) where() string {
	if len(c.texts) == 0 {
		return ""
	}
	return " WHERE " + strings.Join(c.texts, " AND ")
}

func (c *conditions) sources(ids []uuid.UUID) {
	args := make([]any, len(ids))
	for i, id := range ids {
		args[i] = id.String()
	}
	// No source selects nothing: IN () is valid in SQLite.
	c.add("source_id IN ("+placeholders(len(ids))+")", args...)
}

// likePattern looks for a text as it is written.
func likePattern(text string) string {
	return "%" + strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(text) + "%"
}

func eventConditions(filter domain.SecurityEventFilter) *conditions {
	c := &conditions{}
	if filter.SourceID != nil {
		c.add("source_id = ?", filter.SourceID.String())
	}
	if filter.SourceType != "" {
		c.add("source_id IN (SELECT id FROM security_sources WHERE type = ?)", string(filter.SourceType))
	}
	if len(filter.Kinds) > 0 {
		args := make([]any, len(filter.Kinds))
		for i, kind := range filter.Kinds {
			args[i] = string(kind)
		}
		c.add("kind IN ("+placeholders(len(args))+")", args...)
	}
	if len(filter.Severities) > 0 {
		args := make([]any, len(filter.Severities))
		for i, severity := range filter.Severities {
			args[i] = string(severity)
		}
		c.add("severity IN ("+placeholders(len(args))+")", args...)
	}
	if filter.Address != "" {
		c.add("(address = ? OR target_address = ?)", filter.Address, filter.Address)
	}
	if filter.Search != "" {
		pattern := likePattern(filter.Search)
		c.add(`(title LIKE ? ESCAPE '\' OR message LIKE ? ESCAPE '\' OR category LIKE ? ESCAPE '\' OR address LIKE ? ESCAPE '\'
			OR target_address LIKE ? ESCAPE '\' OR country LIKE ? ESCAPE '\' OR as_name LIKE ? ESCAPE '\')`,
			pattern, pattern, pattern, pattern, pattern, pattern, pattern)
	}
	if filter.From != nil {
		c.add("occurred_at >= ?", millis(*filter.From))
	}
	if filter.To != nil {
		c.add("occurred_at < ?", millis(*filter.To))
	}
	return c
}

const eventColumns = `e.id, e.source_id, s.name, s.type, e.event_key, e.kind, e.severity, e.title, e.message, e.category, e.signature_id,
	e.tool_severity, e.scope, e.address, e.port, e.target_address, e.target_port, e.protocol, e.app_protocol, e.country,
	e.as_name, e.action, e.event_count, e.occurred_at, e.started_at, e.received_at`

type scanner interface{ Scan(...any) error }

func scanEvent(row scanner, extra ...any) (domain.SecurityEvent, error) {
	var event domain.SecurityEvent
	var started sql.NullInt64
	var occurred, received int64
	targets := append([]any{&event.ID, &event.SourceID, &event.SourceName, &event.SourceType, &event.Key, &event.Kind, &event.Severity,
		&event.Title, &event.Message, &event.Category, &event.SignatureID, &event.ToolSeverity, &event.Scope, &event.Address, &event.Port,
		&event.TargetAddress, &event.TargetPort, &event.Protocol, &event.AppProtocol, &event.Country, &event.ASName, &event.Action,
		&event.EventCount, &occurred, &started, &received}, extra...)
	if err := row.Scan(targets...); err != nil {
		return domain.SecurityEvent{}, err
	}
	event.OccurredAt, event.ReceivedAt = fromMillis(occurred), fromMillis(received)
	event.StartedAt = nullTime(started)
	return event, nil
}

func nullTime(ms sql.NullInt64) *time.Time {
	if !ms.Valid {
		return nil
	}
	at := fromMillis(ms.Int64)
	return &at
}

func (s *SecurityEventStore) SecurityEvents(ctx context.Context, filter domain.SecurityEventFilter) ([]domain.SecurityEvent, error) {
	c := eventConditions(filter)
	if filter.Cursor != nil {
		at := millis(filter.Cursor.OccurredAt)
		c.add("(occurred_at < ? OR (occurred_at = ? AND id < ?))", at, at, filter.Cursor.ID.String())
	}
	// The page is chosen first: the join only reads the rows of the page.
	rows, err := s.db.QueryContext(ctx, `SELECT `+eventColumns+` FROM (SELECT * FROM security_events`+c.where()+`
		ORDER BY occurred_at DESC, id DESC LIMIT ?) e JOIN security_sources s ON s.id = e.source_id
		ORDER BY e.occurred_at DESC, e.id DESC`, append(c.args, filter.Limit)...)
	if err != nil {
		return nil, fmt.Errorf("read security events: %w", err)
	}
	defer func() { _ = rows.Close() }()
	events := []domain.SecurityEvent{}
	for rows.Next() {
		event, err := scanEvent(rows)
		if err != nil {
			return nil, fmt.Errorf("read security event: %w", err)
		}
		events = append(events, event)
	}
	return events, rows.Err()
}

func (s *SecurityEventStore) SecurityEvent(ctx context.Context, id uuid.UUID) (domain.SecurityEvent, error) {
	var raw string
	event, err := scanEvent(s.db.QueryRowContext(ctx, `SELECT `+eventColumns+`, e.raw FROM security_events e
		JOIN security_sources s ON s.id = e.source_id WHERE e.id = ?`, id.String()), &raw)
	if errors.Is(err, sql.ErrNoRows) {
		return domain.SecurityEvent{}, domain.ErrSecurityEventNotFound
	}
	if err != nil {
		return domain.SecurityEvent{}, fmt.Errorf("read security event: %w", err)
	}
	event.Raw = raw
	return event, nil
}

func (s *SecurityEventStore) SecurityDecisions(ctx context.Context, filter domain.SecurityDecisionFilter) ([]domain.SecurityDecision, error) {
	c := &conditions{}
	column, order, after := "expires_at", "ASC", ">"
	if filter.Ended {
		column, order, after = "ended_at", "DESC", "<"
		c.add("ended_at IS NOT NULL")
	} else {
		// What a disabled source last said is not known to be in force.
		c.add("ended_at IS NULL AND source_id IN (SELECT id FROM security_sources WHERE enabled)")
	}
	if filter.SourceID != nil {
		c.add("source_id = ?", filter.SourceID.String())
	}
	if filter.Search != "" {
		pattern := likePattern(filter.Search)
		c.add(`(value LIKE ? ESCAPE '\' OR scenario LIKE ? ESCAPE '\')`, pattern, pattern)
	}
	if filter.Cursor != nil {
		at := millis(filter.Cursor.OccurredAt)
		c.add("("+column+" "+after+" ? OR ("+column+" = ? AND id "+after+" ?))", at, at, filter.Cursor.ID.String())
	}
	rows, err := s.db.QueryContext(ctx, `SELECT d.id, d.source_id, s.name, d.decision_key, d.type, d.scope, d.value, d.origin, d.scenario,
		d.started_at, d.expires_at, d.ended_at, COALESCE(d.end_reason, '')
		FROM (SELECT * FROM security_decisions`+c.where()+` ORDER BY `+column+` `+order+`, id `+order+` LIMIT ?) d
		JOIN security_sources s ON s.id = d.source_id ORDER BY d.`+column+` `+order+`, d.id `+order, append(c.args, filter.Limit)...)
	if err != nil {
		return nil, fmt.Errorf("read security decisions: %w", err)
	}
	defer func() { _ = rows.Close() }()
	decisions := []domain.SecurityDecision{}
	for rows.Next() {
		var decision domain.SecurityDecision
		var started, ended sql.NullInt64
		var expires int64
		var reason string
		if err := rows.Scan(&decision.ID, &decision.SourceID, &decision.SourceName, &decision.Key, &decision.Type, &decision.Scope, &decision.Value,
			&decision.Origin, &decision.Scenario, &started, &expires, &ended, &reason); err != nil {
			return nil, fmt.Errorf("read security decision: %w", err)
		}
		decision.StartedAt, decision.EndedAt = nullTime(started), nullTime(ended)
		decision.ExpiresAt, decision.EndReason = fromMillis(expires), domain.DecisionEnd(reason)
		decisions = append(decisions, decision)
	}
	return decisions, rows.Err()
}

func (s *SecurityEventStore) SecurityEventCounts(ctx context.Context, window domain.SecurityWindow) ([]domain.SecurityCount, error) {
	start, bar := window.Start.Unix(), int64(window.Bar/time.Second)
	rows, err := s.db.QueryContext(ctx, `SELECT source_id, (bucket_start - ?) / ? AS bar, severity, SUM(event_count)
		FROM security_event_counts WHERE bucket_start >= ? AND bucket_start < ?
		GROUP BY source_id, bar, severity`, start, bar, start, window.End.Unix())
	if err != nil {
		return nil, fmt.Errorf("count security events: %w", err)
	}
	defer func() { _ = rows.Close() }()
	counts := []domain.SecurityCount{}
	for rows.Next() {
		var count domain.SecurityCount
		if err := rows.Scan(&count.SourceID, &count.Bar, &count.Severity, &count.Count); err != nil {
			return nil, fmt.Errorf("count security events: %w", err)
		}
		counts = append(counts, count)
	}
	return counts, rows.Err()
}

func (s *SecurityEventStore) CountSecurityEvents(ctx context.Context, filter domain.SecurityEventFilter) (int, error) {
	c := eventConditions(filter)
	var count int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM security_events`+c.where(), c.args...).Scan(&count); err != nil {
		return 0, fmt.Errorf("count security events: %w", err)
	}
	return count, nil
}

func periodConditions(sources []uuid.UUID, column string, from, to time.Time) *conditions {
	c := &conditions{}
	c.sources(sources)
	c.add(column+" >= ? AND "+column+" < ?", millis(from), millis(to))
	return c
}

func (s *SecurityEventStore) CountEventAddresses(ctx context.Context, sources []uuid.UUID, from, to time.Time) (int, error) {
	c := periodConditions(sources, "occurred_at", from, to)
	c.add("LOWER(scope) = 'ip' AND address <> ''")
	var count int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(DISTINCT address) FROM security_events`+c.where(), c.args...).Scan(&count); err != nil {
		return 0, fmt.Errorf("count security addresses: %w", err)
	}
	return count, nil
}

// rankedFields are the SQL expressions of the ranked values.
var rankedFields = map[ports.RankedField]string{
	ports.RankedTitle:    "title",
	ports.RankedCategory: "category",
	ports.RankedAddress:  "address",
	// "failed" is what Suricata writes when it could not tell.
	ports.RankedProtocol: "CASE WHEN app_protocol IN ('', 'failed') THEN protocol ELSE app_protocol END",
}

func alertConditions(sources []uuid.UUID, from, to time.Time) *conditions {
	c := periodConditions(sources, "occurred_at", from, to)
	c.add("kind = 'alert'")
	return c
}

func (s *SecurityEventStore) TopEventValues(ctx context.Context, field ports.RankedField, sources []uuid.UUID, from, to time.Time, limit int) ([]domain.RankedItem, int, error) {
	expression, ok := rankedFields[field]
	if !ok {
		return nil, 0, fmt.Errorf("rank security events: unknown field %q", field)
	}
	c := alertConditions(sources, from, to)
	// The window function counts the groups before the limit applies.
	rows, err := s.db.QueryContext(ctx, `SELECT `+expression+` AS name, COUNT(*) AS total, COUNT(*) OVER () FROM security_events`+c.where()+`
		GROUP BY name ORDER BY total DESC, name LIMIT ?`, append(c.args, limit)...)
	if err != nil {
		return nil, 0, fmt.Errorf("rank security events: %w", err)
	}
	defer func() { _ = rows.Close() }()
	items, distinct := []domain.RankedItem{}, 0
	for rows.Next() {
		var item domain.RankedItem
		if err := rows.Scan(&item.Name, &item.Count, &distinct); err != nil {
			return nil, 0, fmt.Errorf("rank security events: %w", err)
		}
		items = append(items, item)
	}
	return items, distinct, rows.Err()
}

func (s *SecurityEventStore) TopSignatures(ctx context.Context, sources []uuid.UUID, from, to time.Time, limit int) ([]domain.RankedSignature, int, error) {
	c := alertConditions(sources, from, to)
	// With MAX(), SQLite takes the other columns from the row of the maximum.
	rows, err := s.db.QueryContext(ctx, `SELECT title, category, severity, MAX(occurred_at), COUNT(*) AS total, COUNT(*) OVER ()
		FROM security_events`+c.where()+` GROUP BY title ORDER BY total DESC, title LIMIT ?`, append(c.args, limit)...)
	if err != nil {
		return nil, 0, fmt.Errorf("rank signatures: %w", err)
	}
	defer func() { _ = rows.Close() }()
	signatures, distinct := []domain.RankedSignature{}, 0
	for rows.Next() {
		var signature domain.RankedSignature
		var last int64
		if err := rows.Scan(&signature.Name, &signature.Category, &signature.Severity, &last, &signature.Count, &distinct); err != nil {
			return nil, 0, fmt.Errorf("rank signatures: %w", err)
		}
		signature.LastAt = fromMillis(last)
		signatures = append(signatures, signature)
	}
	return signatures, distinct, rows.Err()
}

func (s *SecurityEventStore) LastAlertAt(ctx context.Context, sources []uuid.UUID) (*time.Time, error) {
	c := &conditions{}
	c.sources(sources)
	c.add("kind = 'alert'")
	var last sql.NullInt64
	if err := s.db.QueryRowContext(ctx, `SELECT MAX(occurred_at) FROM security_events`+c.where(), c.args...).Scan(&last); err != nil {
		return nil, fmt.Errorf("read the last alert: %w", err)
	}
	return nullTime(last), nil
}

func (s *SecurityEventStore) CountTrafficRecords(ctx context.Context, sources []uuid.UUID, from, to time.Time) (map[domain.SecurityEventKind]int, error) {
	c := periodConditions(sources, "occurred_at", from, to)
	c.add("kind <> 'alert'")
	rows, err := s.db.QueryContext(ctx, `SELECT kind, COUNT(*) FROM security_events`+c.where()+` GROUP BY kind`, c.args...)
	if err != nil {
		return nil, fmt.Errorf("count traffic records: %w", err)
	}
	defer func() { _ = rows.Close() }()
	counts := map[domain.SecurityEventKind]int{}
	for rows.Next() {
		var kind domain.SecurityEventKind
		var count int
		if err := rows.Scan(&kind, &count); err != nil {
			return nil, fmt.Errorf("count traffic records: %w", err)
		}
		counts[kind] = count
	}
	return counts, rows.Err()
}

func (s *SecurityEventStore) SecurityIntakeCounts(ctx context.Context, from, to time.Time) (map[uuid.UUID]domain.IntakeCounts, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT source_id, SUM(received), SUM(unreadable), SUM(dropped), SUM(refused)
		FROM security_intake_counts WHERE bucket_start >= ? AND bucket_start < ? GROUP BY source_id`, from.Unix(), to.Unix())
	if err != nil {
		return nil, fmt.Errorf("count security messages: %w", err)
	}
	defer func() { _ = rows.Close() }()
	counts := map[uuid.UUID]domain.IntakeCounts{}
	for rows.Next() {
		var id uuid.UUID
		var count domain.IntakeCounts
		if err := rows.Scan(&id, &count.Received, &count.Unreadable, &count.Dropped, &count.Refused); err != nil {
			return nil, fmt.Errorf("count security messages: %w", err)
		}
		counts[id] = count
	}
	return counts, rows.Err()
}

func (s *SecurityEventStore) CountDecisions(ctx context.Context, sources []uuid.UUID, from, to time.Time) (domain.SecurityDecisionCounts, error) {
	var counts domain.SecurityDecisionCounts
	active := &conditions{}
	active.sources(sources)
	active.add("ended_at IS NULL")
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*),
		COUNT(DISTINCT CASE WHEN LOWER(scope) = 'ip' THEN value END),
		COUNT(DISTINCT CASE WHEN LOWER(scope) <> 'ip' THEN scope || ' ' || value END)
		FROM security_decisions`+active.where(), active.args...).Scan(&counts.Active, &counts.Addresses, &counts.OtherTargets); err != nil {
		return counts, fmt.Errorf("count active security decisions: %w", err)
	}
	ended := periodConditions(sources, "ended_at", from, to)
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(CASE WHEN end_reason = 'expired' THEN 1 END), COUNT(CASE WHEN end_reason = 'lifted' THEN 1 END)
		FROM security_decisions`+ended.where(), ended.args...).Scan(&counts.Expired, &counts.Lifted); err != nil {
		return counts, fmt.Errorf("count ended security decisions: %w", err)
	}
	return counts, nil
}

func (s *SecurityEventStore) PurgeSecurityEvents(ctx context.Context, before time.Time, keep, keepRecords, limit int) (int, error) {
	deleted := 0
	for _, purge := range []struct {
		statement string
		args      []any
	}{
		{`DELETE FROM security_events WHERE id IN (SELECT id FROM security_events WHERE occurred_at < ? ORDER BY occurred_at LIMIT ?)`,
			[]any{millis(before), limit}},
		{`DELETE FROM security_events WHERE id IN (SELECT id FROM security_events WHERE kind <> 'alert' ORDER BY occurred_at DESC, id DESC LIMIT ? OFFSET ?)`,
			[]any{limit, keepRecords}},
		// The records still to delete do not count: they would push alerts out.
		{`DELETE FROM security_events WHERE id IN (SELECT id FROM security_events ORDER BY occurred_at DESC, id DESC
			LIMIT ? OFFSET ? + (SELECT MAX(0, COUNT(*) - ?) FROM security_events WHERE kind <> 'alert'))`,
			[]any{limit, keep, keepRecords}},
		{`DELETE FROM security_intake_counts WHERE (source_id, bucket_start) IN
			(SELECT source_id, bucket_start FROM security_intake_counts WHERE bucket_start < ? ORDER BY bucket_start LIMIT ?)`,
			[]any{before.Unix(), limit}},
		{`DELETE FROM security_event_counts WHERE (source_id, bucket_start, severity) IN
			(SELECT source_id, bucket_start, severity FROM security_event_counts WHERE bucket_start < ? ORDER BY bucket_start LIMIT ?)`,
			[]any{before.Unix(), limit}},
		{`DELETE FROM security_decisions WHERE id IN (SELECT id FROM security_decisions WHERE ended_at < ? ORDER BY ended_at LIMIT ?)`,
			[]any{millis(before), limit}},
	} {
		result, err := s.db.ExecContext(ctx, purge.statement, purge.args...)
		if err != nil {
			return deleted, fmt.Errorf("purge security events: %w", err)
		}
		rows, err := result.RowsAffected()
		if err != nil {
			return deleted, fmt.Errorf("purge security events: %w", err)
		}
		deleted += int(rows)
	}
	return deleted, nil
}
