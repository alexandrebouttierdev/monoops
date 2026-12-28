package suricata

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"monoops/backend/internal/adapters/eventjson"
	"monoops/backend/internal/domain"
)

// maxClockLead is how far ahead of the Manager a sensor may be: a later date
// is replaced by the time of the reading, or the event would stay on top
// until that day. The original JSON keeps the date of the sensor.
const maxClockLead = 5 * time.Minute

// timestampLayouts: Suricata writes the first; a relay may rewrite it.
var timestampLayouts = []string{"2006-01-02T15:04:05.999999999Z0700", time.RFC3339Nano}

// eveEvent holds the fields MonoOps reads in an EVE event. A field of
// another type than expected is left empty.
type eveEvent struct {
	Timestamp string `json:"timestamp"`
	EventType string `json:"event_type"`
	SrcIP     string `json:"src_ip"`
	SrcPort   *int   `json:"src_port"`
	DestIP    string `json:"dest_ip"`
	DestPort  *int   `json:"dest_port"`
	Proto     string `json:"proto"`
	AppProto  string `json:"app_proto"`
	Alert     *struct {
		Action      string          `json:"action"`
		SignatureID *int64          `json:"signature_id"`
		Signature   string          `json:"signature"`
		Category    string          `json:"category"`
		Severity    *int            `json:"severity"`
		Metadata    json.RawMessage `json:"metadata"`
	} `json:"alert"`
	Anomaly struct {
		Type  string `json:"type"`
		Event string `json:"event"`
	} `json:"anomaly"`
	DNS  dnsFields `json:"dns"`
	HTTP struct {
		Hostname string `json:"hostname"`
		Method   string `json:"http_method"`
		URL      string `json:"url"`
	} `json:"http"`
	TLS struct {
		SNI     string `json:"sni"`
		Subject string `json:"subject"`
	} `json:"tls"`
	Stats struct {
		Uptime  int64 `json:"uptime"`
		Capture struct {
			Packets *int64 `json:"kernel_packets"`
			Drops   *int64 `json:"kernel_drops"`
		} `json:"capture"`
	} `json:"stats"`
}

type dnsName struct {
	Name string `json:"rrname"`
	Type string `json:"rrtype"`
}

// dnsFields holds the question of a DNS event: on the object itself in
// Suricata 7, in "queries" in Suricata 8, in "query" inside an alert.
type dnsFields struct {
	dnsName
	Queries []dnsName `json:"queries"`
	Query   []dnsName `json:"query"`
}

// reading is what one line or one message holds. Event and Sensor are nil
// for an event the source does not keep.
type reading struct {
	Event  *domain.SecurityEvent
	Sensor *domain.SuricataSensor
}

// parseEvent reads one EVE event; false when the line is not one.
func parseEvent(line []byte, source domain.SecuritySource, now time.Time) (reading, bool) {
	line = bytes.TrimSpace(line)
	var eve eveEvent
	var mismatch *json.UnmarshalTypeError
	if err := json.Unmarshal(line, &eve); err != nil && !errors.As(err, &mismatch) {
		return reading{}, false
	}
	occurred, ok := parseTimestamp(eve.Timestamp)
	if !ok || eve.EventType == "" {
		return reading{}, false
	}
	if occurred.After(now.Add(maxClockLead)) {
		occurred = now
	}
	kind := domain.SecurityEventKind(eve.EventType)
	if !source.Keeps(kind) {
		return reading{}, true
	}
	if kind == domain.EventStats {
		return reading{Sensor: eve.sensor(occurred)}, true
	}
	event, ok := eve.event(kind)
	if !ok {
		return reading{}, false
	}
	// Two lines are the same event when they are the same text: Suricata
	// gives no identifier, and a line may be read or received twice.
	digest := sha256.Sum256(line)
	event.Key = hex.EncodeToString(digest[:16])
	event.OccurredAt, event.ReceivedAt, event.Raw = occurred, now, cleanEvent(line)
	return reading{Event: &event}, true
}

func parseTimestamp(value string) (time.Time, bool) {
	for _, layout := range timestampLayouts {
		if at, err := time.Parse(layout, value); err == nil && at.Year() >= 2000 {
			return at.UTC(), true
		}
	}
	return time.Time{}, false
}

// sensor is nil when the capture does not count its packets: nothing lost
// and not known are two things.
func (e eveEvent) sensor(at time.Time) *domain.SuricataSensor {
	capture := e.Stats.Capture
	if capture.Packets == nil || capture.Drops == nil {
		return nil
	}
	return &domain.SuricataSensor{ReportedAt: at, UptimeSeconds: e.Stats.Uptime, Packets: *capture.Packets, Dropped: *capture.Drops}
}

func (e eveEvent) event(kind domain.SecurityEventKind) (domain.SecurityEvent, bool) {
	field := func(value string) string { return domain.CleanSecurityText(value, domain.MaxSecurityFieldBytes) }
	event := domain.SecurityEvent{
		SourceType: domain.SecuritySourceSuricata, Kind: kind, Severity: domain.SeverityNone,
		Address: address(e.SrcIP), Port: port(e.SrcPort), TargetAddress: address(e.DestIP), TargetPort: port(e.DestPort),
		Protocol: field(e.Proto), AppProtocol: field(e.AppProto),
	}
	if event.Address != "" {
		event.Scope = "Ip"
	}
	subject := e.subject(kind)
	if kind != domain.EventAlert {
		event.Title = domain.CleanSecurityText(cmp.Or(subject, e.EventType), domain.MaxSecurityTitleBytes)
		if kind == domain.EventAnomaly {
			event.Category = field(e.Anomaly.Type)
		}
		return event, true
	}
	alert := e.Alert
	if alert == nil {
		return event, false
	}
	event.Title = domain.CleanSecurityText(alert.Signature, domain.MaxSecurityTitleBytes)
	if event.Title == "" {
		if alert.SignatureID == nil {
			return event, false
		}
		event.Title = "SID " + strconv.FormatInt(*alert.SignatureID, 10)
	}
	event.Message = domain.CleanSecurityText(subject, domain.MaxSecurityMessageBytes)
	event.Category, event.SignatureID, event.ToolSeverity = field(alert.Category), alert.SignatureID, alert.Severity
	event.Severity = domain.SuricataSeverity(alert.Severity, statedSeverity(alert.Metadata))
	event.Action = strings.ToLower(field(alert.Action))
	return event, true
}

// subject is what the traffic was about: a request, a name, a server. For an
// alert, whatever its application protocol tells.
func (e eveEvent) subject(kind domain.SecurityEventKind) string {
	switch {
	case kind == domain.EventAnomaly:
		return e.Anomaly.Event
	case kind == domain.EventFlow:
		if e.AppProto != "" && e.AppProto != "failed" {
			return e.Proto + " " + e.AppProto
		}
		return e.Proto
	case e.HTTP.URL != "" || e.HTTP.Hostname != "":
		url := e.HTTP.URL
		if strings.HasPrefix(url, "/") {
			url = e.HTTP.Hostname + url
		}
		// The parameters are left out of the text people read.
		url, _, _ = strings.Cut(cmp.Or(url, e.HTTP.Hostname), "?")
		return strings.TrimSpace(e.HTTP.Method + " " + url)
	case e.TLS.SNI != "" || e.TLS.Subject != "":
		return cmp.Or(e.TLS.SNI, e.TLS.Subject)
	}
	for _, question := range append(append([]dnsName{e.DNS.dnsName}, e.DNS.Queries...), e.DNS.Query...) {
		if question.Name != "" {
			return strings.TrimSpace(question.Name + " " + question.Type)
		}
	}
	return ""
}

// statedSeverity reads signature_severity in the metadata of a rule: a list
// of texts in EVE, a plain text after some relays.
func statedSeverity(metadata json.RawMessage) string {
	var fields map[string]json.RawMessage
	if json.Unmarshal(metadata, &fields) != nil {
		return ""
	}
	var values []string
	if json.Unmarshal(fields["signature_severity"], &values) == nil && len(values) > 0 {
		return values[0]
	}
	var value string
	_ = json.Unmarshal(fields["signature_severity"], &value) // left empty otherwise
	return value
}

// address gives the short form of an IP address: Suricata writes the IPv6
// ones in full.
func address(value string) string {
	if parsed, err := netip.ParseAddr(value); err == nil {
		return parsed.String()
	}
	return domain.CleanSecurityText(value, domain.MaxSecurityFieldBytes)
}

func port(value *int) *int {
	if value == nil || *value < 0 || *value > 65535 {
		return nil
	}
	return value
}

// droppedKeys are the contents of the traffic: they may hold anything a user
// typed, and MonoOps does not need them.
var droppedKeys = []string{"payload", "packet", "http_request_body", "http_response_body"}

// cleanEvent keeps the original event readable, without the contents of the
// traffic nor what may hold a secret, within domain.MaxSecurityRawBytes.
func cleanEvent(line []byte) string {
	decoder := json.NewDecoder(bytes.NewReader(line))
	decoder.UseNumber()
	var event map[string]any
	if decoder.Decode(&event) != nil {
		return ""
	}
	dropContents(event)
	cleaned, _ := eventjson.Clean(event).(map[string]any)
	var omitted []string
	for {
		if len(omitted) > 0 {
			cleaned["omitted"] = omitted
		}
		data, err := json.Marshal(cleaned)
		if err != nil {
			return ""
		}
		if len(data) <= domain.MaxSecurityRawBytes {
			return string(data)
		}
		// The largest part leaves first; the alert itself stays.
		largest, size := "", 0
		for key, value := range cleaned {
			if part, err := json.Marshal(value); err == nil && key != "alert" && key != "omitted" && len(part) > size {
				largest, size = key, len(part)
			}
		}
		if largest == "" {
			return ""
		}
		delete(cleaned, largest)
		omitted = append(omitted, largest)
	}
}

func dropContents(value any) {
	switch v := value.(type) {
	case map[string]any:
		for key, element := range v {
			drop := false
			for _, prefix := range droppedKeys {
				drop = drop || strings.HasPrefix(strings.ToLower(key), prefix)
			}
			if drop {
				delete(v, key)
				continue
			}
			dropContents(element)
		}
	case []any:
		for _, element := range v {
			dropContents(element)
		}
	}
}
