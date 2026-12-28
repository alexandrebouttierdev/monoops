package suricata

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"monoops/backend/internal/domain"
)

var readAt = time.Date(2026, 12, 28, 9, 0, 0, 0, time.UTC)

func captured(t *testing.T, name string) [][]byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return bytes.Split(bytes.TrimSpace(data), []byte("\n"))
}

func fileSource(path string, types ...domain.SecurityEventKind) domain.SecuritySource {
	return domain.SecuritySource{Name: "Sonde", Type: domain.SecuritySourceSuricata, Enabled: true,
		Settings: domain.SecuritySourceSettings{Access: domain.SuricataFile, Path: path, EventTypes: types}}
}

// Both captures come from real sensors that saw the same requests; only the
// addresses were replaced.
func TestTheAlertsOfSuricata7And8AreReadAlike(t *testing.T) {
	type summary struct {
		title, category, severity, message string
		toolSeverity                       int
	}
	want := []summary{
		{"LAB critique", "Web Application Attack", "critical", "GET 192.0.2.10/lab-critique", 1},
		{"LAB haute", "", "high", "GET 192.0.2.10/lab-haute", 1},
		{"LAB moyenne", "Attempted Information Leak", "medium", "GET 192.0.2.10/lab-moyenne", 2},
		{"LAB sans classe", "", "low", "GET 192.0.2.10/lab-sans", 3},
		{"LAB info", "", "info", "GET 192.0.2.10/lab-info", 5},
	}
	for _, name := range []string{"eve-7.0.17.json", "eve-8.0.9.json"} {
		var got []domain.SecurityEvent
		for _, line := range captured(t, name) {
			read, ok := parseEvent(line, fileSource(""), readAt)
			if !ok {
				t.Fatalf("%s: unreadable line %s", name, line)
			}
			if read.Event != nil {
				got = append(got, *read.Event)
			}
			if read.Sensor != nil {
				t.Errorf("%s: a report of the sensor is kept unasked", name)
			}
		}
		if len(got) < len(want) {
			t.Fatalf("%s: %d alerts, want %d at least", name, len(got), len(want))
		}
		for i, expected := range want {
			event := got[i]
			if (summary{event.Title, event.Category, string(event.Severity), event.Message, *event.ToolSeverity}) != expected {
				t.Errorf("%s: alert %d = %+v, want %+v", name, i, event, expected)
			}
			if event.Kind != domain.EventAlert || event.Address != "203.0.113.45" || event.TargetAddress != "192.0.2.10" || *event.TargetPort != 8080 ||
				*event.Port == 0 || event.Protocol != "TCP" || event.AppProtocol != "http" || event.Action != "allowed" || *event.SignatureID < 9000001 ||
				event.OccurredAt.Year() != 2026 || !event.ReceivedAt.Equal(readAt) || len(event.Key) != 32 || !json.Valid([]byte(event.Raw)) {
				t.Errorf("%s: alert %d = %+v", name, i, event)
			}
		}
	}
}

func TestOtherTypesAreKeptOnRequest(t *testing.T) {
	source := fileSource("", domain.EventHTTP, domain.EventFlow, domain.EventStats)
	kinds, sensors := map[domain.SecurityEventKind]int{}, 0
	for _, line := range captured(t, "eve-8.0.9.json") {
		read, ok := parseEvent(line, source, readAt)
		if !ok {
			t.Fatalf("unreadable line %s", line)
		}
		if read.Sensor != nil {
			sensors++
			if read.Sensor.Packets != 51 || read.Sensor.Dropped != 0 || read.Sensor.UptimeSeconds != 8 {
				t.Errorf("sensor = %+v", read.Sensor)
			}
		}
		if read.Event == nil {
			continue
		}
		kinds[read.Event.Kind]++
		if read.Event.Kind != domain.EventAlert && (read.Event.Severity != domain.SeverityNone || read.Event.Title == "") {
			t.Errorf("record = %+v", read.Event)
		}
		if read.Event.Kind == domain.EventFlow && read.Event.Protocol == "IPv6-ICMP" && (read.Event.Address != "fe80::1" || read.Event.Port != nil) {
			t.Errorf("an address is not in its short form, or a port was made up: %+v", read.Event)
		}
	}
	if sensors != 1 || kinds[domain.EventHTTP] != 1 || kinds[domain.EventFlow] != 2 || kinds["mdns"] != 0 {
		t.Errorf("sensors = %d, kinds = %v", sensors, kinds)
	}
}

func TestEventsOfEveryType(t *testing.T) {
	const head = `{"timestamp":"2026-12-28T08:00:00.000001+0000","src_ip":"192.0.2.4","dest_ip":"192.0.2.53","proto":"UDP",`
	source := fileSource("", domain.SuricataEventTypes...)
	for body, want := range map[string]struct{ title, category string }{
		`"event_type":"dns","dns":{"version":2,"type":"query","rrname":"example.org","rrtype":"A"}}`:                  {"example.org A", ""},
		`"event_type":"dns","dns":{"version":3,"type":"request","queries":[{"rrname":"example.org","rrtype":"MX"}]}}`: {"example.org MX", ""},
		`"event_type":"tls","tls":{"sni":"www.example.org","version":"TLS 1.3"}}`:                                     {"www.example.org", ""},
		`"event_type":"tls","tls":{"version":"TLS 1.3"}}`:                                                             {"tls", ""},
		`"event_type":"http","http":{"hostname":"example.org","url":"/a?token=x","http_method":"POST"}}`:              {"POST example.org/a", ""},
		`"event_type":"http","http":{"url":"http://example.org/a?b"}}`:                                                {"http://example.org/a", ""},
		`"event_type":"anomaly","anomaly":{"type":"applayer","event":"INVALID_RECORD_TYPE","layer":"proto_parser"}}`:  {"INVALID_RECORD_TYPE", "applayer"},
		`"event_type":"flow","app_proto":"dns","flow":{"state":"established"}}`:                                       {"UDP dns", ""},
		`"event_type":"alert","alert":{"signature_id":7,"severity":"high"}}`:                                          {"SID 7", ""},
	} {
		read, ok := parseEvent([]byte(head+body), source, readAt)
		if !ok || read.Event == nil || read.Event.Title != want.title || read.Event.Category != want.category || read.Event.Severity != domain.SeverityNone {
			t.Errorf("%s = (%+v, %v), want %+v", body, read.Event, ok, want)
		}
	}
	// Packets that are not counted are not zero packets.
	read, ok := parseEvent([]byte(head+`"event_type":"stats","stats":{"uptime":5,"decoder":{"pkts":9}}}`), source, readAt)
	if !ok || read.Sensor != nil || read.Event != nil {
		t.Errorf("stats without capture = (%+v, %v)", read, ok)
	}
}

func TestWhatIsNotAnEVEEventIsUnreadable(t *testing.T) {
	for _, line := range []string{
		"", "not json", "{}", "[]", "null", `"text"`, `{"event_type":"alert"}`, `{"timestamp":"2026-12-28T08:00:00.000001+0000"}`,
		`{"timestamp":"yesterday","event_type":"alert","alert":{"signature":"a"}}`,
		`{"timestamp":"2026-12-28T08:00:00.000001+0000","event_type":"alert"}`,
		`{"timestamp":"2026-12-28T08:00:00.000001+0000","event_type":"alert","alert":{}}`,
		`{"timestamp":"2026-12-28T08:00:00.000001+0000","event_type":"alert","alert":{"signature":"cut`,
	} {
		if read, ok := parseEvent([]byte(line), fileSource(""), readAt); ok {
			t.Errorf("%q is read as %+v", line, read)
		}
	}
}

func TestTheDateOfAnEvent(t *testing.T) {
	line := func(date string) []byte {
		return []byte(`{"timestamp":"` + date + `","event_type":"alert","alert":{"signature":"a"}}`)
	}
	for date, want := range map[string]time.Time{
		"2026-12-28T10:30:00.250000+0200": time.Date(2026, 12, 28, 8, 30, 0, 250000000, time.UTC),
		"2026-12-28T08:30:00Z":            time.Date(2026, 12, 28, 8, 30, 0, 0, time.UTC),
		"2026-12-28T10:30:00+02:00":       time.Date(2026, 12, 28, 8, 30, 0, 0, time.UTC),
		// A sensor ahead by a day does not hide the events to come.
		"2026-12-29T09:00:00.000000+0000": readAt,
	} {
		read, ok := parseEvent(line(date), fileSource(""), readAt)
		if !ok || !read.Event.OccurredAt.Equal(want) {
			t.Errorf("%s = (%+v, %v), want %v", date, read.Event, ok, want)
		}
	}
	first, _ := parseEvent(line("2026-12-28T08:30:00Z"), fileSource(""), readAt)
	again, _ := parseEvent(append(line("2026-12-28T08:30:00Z"), '\n'), fileSource(""), readAt.Add(time.Hour))
	other, _ := parseEvent(line("2026-12-28T08:30:01Z"), fileSource(""), readAt)
	if first.Event.Key != again.Event.Key || first.Event.Key == other.Event.Key {
		t.Error("the same line is another event, or another line the same event")
	}
}

func TestTheContentsOfTheTrafficAreNeverStored(t *testing.T) {
	line := `{"timestamp":"2026-12-28T08:00:00.000001+0000","event_type":"alert","payload":"U0VDUkVU","payload_printable":"SECRET","packet":"U0VDUkVU",
		"packet_info":{"linktype":1},"alert":{"signature":"a","severity":1},"http":{"url":"/a?token=SECRET","http_request_body_printable":"SECRET",
		"http_response_body":"U0VDUkVU","request_headers":[{"name":"Authorization","value":"SECRET"},{"name":"Host","value":"example.org"}]}}`
	read, ok := parseEvent([]byte(line), fileSource(""), readAt)
	if !ok || strings.Contains(read.Event.Raw, "SECRET") || strings.Contains(read.Event.Raw, "U0VDUkVU") || !strings.Contains(read.Event.Raw, "example.org") {
		t.Fatalf("stored event = %s", read.Event.Raw)
	}
	if strings.Contains(read.Event.Message, "SECRET") {
		t.Errorf("message = %s", read.Event.Message)
	}
	// A large event is cut, not lost: the alert stays.
	files := strings.Repeat(`{"filename":"`+strings.Repeat("a", 400)+`"},`, 100)
	line = `{"timestamp":"2026-12-28T08:00:00.000001+0000","event_type":"alert","alert":{"signature":"a"},"src_ip":"192.0.2.1","files":[` + strings.TrimSuffix(files, ",") + `]}`
	read, ok = parseEvent([]byte(line), fileSource(""), readAt)
	if !ok || len(read.Event.Raw) > domain.MaxSecurityRawBytes || !strings.Contains(read.Event.Raw, `"omitted":["files"]`) || !strings.Contains(read.Event.Raw, `"signature":"a"`) {
		t.Fatalf("large event = %d bytes", len(read.Event.Raw))
	}
}

func FuzzParseEvent(f *testing.F) {
	for _, name := range []string{"eve-7.0.17.json", "eve-8.0.9.json"} {
		data, err := os.ReadFile(filepath.Join("testdata", name))
		if err != nil {
			f.Fatal(err)
		}
		for line := range bytes.SplitSeq(data, []byte("\n")) {
			f.Add(line)
		}
	}
	source := fileSource("", domain.SuricataEventTypes...)
	f.Fuzz(func(t *testing.T, line []byte) {
		read, ok := parseEvent(line, source, readAt)
		if !ok || read.Event == nil {
			return
		}
		event := read.Event
		if event.Title == "" || len(event.Title) > domain.MaxSecurityTitleBytes || len(event.Message) > domain.MaxSecurityMessageBytes ||
			len(event.Category) > domain.MaxSecurityFieldBytes || len(event.Raw) > domain.MaxSecurityRawBytes || event.OccurredAt.After(readAt.Add(maxClockLead)) {
			t.Fatalf("event out of bounds: %+v", event)
		}
	})
}
