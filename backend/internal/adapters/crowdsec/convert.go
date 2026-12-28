package crowdsec

import (
	"bytes"
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"time"

	"monoops/backend/internal/domain"
)

// Bounds of the original JSON: log lines, and decisions of an import.
const (
	maxRawEvents    = 10
	maxRawDecisions = 20
)

type alertAnswer struct {
	ID          int64            `json:"id"`
	CreatedAt   time.Time        `json:"created_at"`
	StartAt     string           `json:"start_at"`
	Scenario    string           `json:"scenario"`
	Message     string           `json:"message"`
	EventsCount *int             `json:"events_count"`
	Simulated   bool             `json:"simulated"`
	Decisions   []decisionAnswer `json:"decisions"`
	Source      struct {
		Scope  string `json:"scope"`
		Value  string `json:"value"`
		IP     string `json:"ip"`
		Cn     string `json:"cn"`
		ASName string `json:"as_name"`
	} `json:"source"`
}

type decisionAnswer struct {
	ID        int64  `json:"id"`
	Type      string `json:"type"`
	Scope     string `json:"scope"`
	Value     string `json:"value"`
	Origin    string `json:"origin"`
	Scenario  string `json:"scenario"`
	Duration  string `json:"duration"`
	Simulated bool   `json:"simulated"`
}

// toEvent converts an alert; false drops one without date nor scenario.
func toEvent(raw json.RawMessage, now time.Time) (domain.SecurityEvent, bool) {
	var alert alertAnswer
	if json.Unmarshal(raw, &alert) != nil || alert.CreatedAt.IsZero() {
		return domain.SecurityEvent{}, false
	}
	event := domain.SecurityEvent{
		SourceType: domain.SecuritySourceCrowdSec,
		// The identifiers start again with a new CrowdSec database: the
		// date tells the two alerts apart.
		Key:      strconv.FormatInt(alert.ID, 10) + "|" + alert.CreatedAt.UTC().Format(time.RFC3339),
		Severity: domain.SeverityNone,
		Title:    domain.CleanSecurityText(alert.Scenario, domain.MaxSecurityTitleBytes),
		Message:  domain.CleanSecurityText(alert.Message, domain.MaxSecurityMessageBytes),
		Scope:    domain.CleanSecurityText(alert.Source.Scope, domain.MaxSecurityFieldBytes),
		Address:  domain.CleanSecurityText(alert.Source.Value, domain.MaxSecurityFieldBytes),
		Country:  domain.CleanSecurityText(alert.Source.Cn, domain.MaxSecurityFieldBytes),
		ASName:   domain.CleanSecurityText(alert.Source.ASName, domain.MaxSecurityFieldBytes),
		Action:   action(alert), EventCount: alert.EventsCount,
		OccurredAt: alert.CreatedAt.UTC(), ReceivedAt: now, Raw: cleanAlert(raw),
	}
	if event.Address == "" {
		event.Address = domain.CleanSecurityText(alert.Source.IP, domain.MaxSecurityFieldBytes)
	}
	if event.Title == "" {
		if event.Title = event.Message; event.Title == "" {
			return domain.SecurityEvent{}, false
		}
	}
	if started, err := time.Parse(time.RFC3339, alert.StartAt); err == nil {
		started = started.UTC()
		event.StartedAt = &started
	}
	return event, true
}

// action tells what CrowdSec decided: the types of the decisions.
func action(alert alertAnswer) string {
	if alert.Simulated {
		return "simulation"
	}
	var types []string
	for _, decision := range alert.Decisions {
		name := strings.ToLower(domain.CleanSecurityText(decision.Type, domain.MaxSecurityFieldBytes))
		if name != "" && !slices.Contains(types, name) {
			types = append(types, name)
		}
	}
	return domain.CleanSecurityText(strings.Join(types, ", "), domain.MaxSecurityFieldBytes)
}

// toDecision converts a decision in force. duration is the time left at the
// reading ("3h59m40s"), zero or negative once the decision ended.
func toDecision(answer decisionAnswer, startedAt *time.Time, now time.Time) (domain.SecurityDecision, bool) {
	left, err := time.ParseDuration(answer.Duration)
	if err != nil || left <= 0 || answer.Simulated || strings.EqualFold(answer.Origin, "CAPI") || answer.Origin == "lists" {
		return domain.SecurityDecision{}, false
	}
	return domain.SecurityDecision{
		Key:  strconv.FormatInt(answer.ID, 10) + "|" + answer.Value,
		Type: answer.Type, Scope: answer.Scope, Value: answer.Value, Origin: answer.Origin, Scenario: answer.Scenario,
		StartedAt: startedAt, ExpiresAt: now.Add(left),
	}.Clean()
}

// sensitiveKeys are parts of the names whose value is never stored.
var sensitiveKeys = []string{"password", "passwd", "secret", "token", "cookie", "authorization", "api_key", "apikey", "body", "http_args"}

// cleanAlert keeps the original alert readable: its first log lines, without
// what may hold a secret, within domain.MaxSecurityRawBytes.
func cleanAlert(raw json.RawMessage) string {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var alert map[string]any
	if decoder.Decode(&alert) != nil {
		return ""
	}
	events, _ := alert["events"].([]any)
	delete(alert, "events")
	if decisions, _ := alert["decisions"].([]any); len(decisions) > maxRawDecisions {
		alert["decisions"], alert["decisions_omitted"] = decisions[:maxRawDecisions], len(decisions)-maxRawDecisions
	}
	cleaned, _ := cleanValue(alert).(map[string]any)
	for _, keep := range []int{maxRawEvents, 3, 1, 0} {
		kept := events[:min(keep, len(events))]
		cleaned["events"] = cleanValue(kept)
		if omitted := len(events) - len(kept); omitted > 0 {
			cleaned["events_omitted"] = omitted
		}
		if data, err := json.Marshal(cleaned); err == nil && len(data) <= domain.MaxSecurityRawBytes {
			return string(data)
		}
	}
	return ""
}

func cleanValue(value any) any {
	switch v := value.(type) {
	case map[string]any:
		out := make(map[string]any, len(v))
		// CrowdSec writes its metadata as {"key": name, "value": text}.
		name, isPair := v["key"].(string)
		for key, element := range v {
			if sensitive(key) || (isPair && key == "value" && sensitive(name)) {
				element = "[masqué]"
			}
			out[domain.CleanSecurityText(key, domain.MaxSecurityFieldBytes)] = cleanValue(element)
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i, element := range v {
			out[i] = cleanValue(element)
		}
		return out
	case string:
		return domain.CleanSecurityText(maskQuery(v), domain.MaxSecurityMessageBytes)
	}
	return value
}

func sensitive(name string) bool {
	name = strings.ToLower(name)
	for _, part := range sensitiveKeys {
		if strings.Contains(name, part) {
			return true
		}
	}
	return false
}

// maskQuery drops the parameters of a URL or of a request path: they often
// carry a token.
func maskQuery(text string) string {
	at := strings.IndexByte(text, '?')
	if at < 0 || !strings.Contains(text[:at], "/") {
		return text
	}
	rest := ""
	if end := strings.IndexAny(text[at:], " \"'"); end >= 0 {
		rest = text[at+end:]
	}
	return text[:at] + "?[masqué]" + rest
}
