package domain

import (
	"crypto/x509"
	"encoding/pem"
	"net/netip"
	"path"
	"slices"
	"strings"
	"time"
)

// SuricataEventTypes are the types of EVE events a source may keep besides
// the alerts, in the order they are stored.
var SuricataEventTypes = []SecurityEventKind{EventAnomaly, EventDNS, EventHTTP, EventTLS, EventFlow, EventStats}

// SuricataSensor is the last report of Suricata on itself (event type
// "stats"). A sensor that drops packets does not see everything. The numbers
// count from the start of Suricata.
type SuricataSensor struct {
	ReportedAt    time.Time `json:"reportedAt"`
	UptimeSeconds int64     `json:"uptimeSeconds"`
	Packets       int64     `json:"packets"`
	Dropped       int64     `json:"dropped"`
}

// IntakeCounts counts what an input of Suricata received.
type IntakeCounts struct {
	// Received counts the readable messages, whatever their type.
	Received int
	// Unreadable counts what is not an EVE event, or is too long.
	Unreadable int
	// Dropped counts the events that came faster than they are written.
	Dropped int
	// Refused counts the connections and datagrams of senders that are not
	// allowed, and the connections closed before any message: failed TLS
	// handshake, or too many at once.
	Refused int
}

// Add sums two counts.
func (c IntakeCounts) Add(other IntakeCounts) IntakeCounts {
	return IntakeCounts{
		Received: c.Received + other.Received, Unreadable: c.Unreadable + other.Unreadable,
		Dropped: c.Dropped + other.Dropped, Refused: c.Refused + other.Refused,
	}
}

// SecurityIntake is what an input of Suricata read since the last one.
type SecurityIntake struct {
	Events []SecurityEvent
	Counts IntakeCounts
	// Position is where the reading of a file goes on once these events are
	// stored; empty when it did not move.
	Position string
	// Sensor is nil when Suricata did not report on itself.
	Sensor *SuricataSensor
	// RefusedFrom is the last sender refused, for the log.
	RefusedFrom string
	// UpToDate: everything there was to read is in this intake or before.
	UpToDate bool
}

// SuricataSummary counts what the Suricata sources reported. The numbers of
// alerts, signatures and addresses are three different things.
type SuricataSummary struct {
	// Alerts is nil until a source was read: nothing read is not zero.
	Alerts     *SuricataAlertCounts
	Signatures []RankedSignature
	// Categories, Addresses (origin of the traffic) and Protocols rank the
	// alerts; an empty name was not given by Suricata.
	Categories []RankedItem
	Addresses  []RankedItem
	Protocols  []RankedItem
	// LastAlertAt is the last alert, whatever the window.
	LastAlertAt *time.Time
}

// SuricataAlertCounts counts the alerts of a window, and the distinct
// signatures, categories, addresses and protocols they hold.
type SuricataAlertCounts struct {
	Total      int
	Recent     int
	Severities map[SecuritySeverity]int
	Signatures int
	Categories int
	Addresses  int
	Protocols  int
}

// RankedSignature is a signature with its alerts; the category and the
// severity are the ones of the last.
type RankedSignature struct {
	Name     string
	Category string
	Severity SecuritySeverity
	LastAt   time.Time
	Count    int
}

func (s SecuritySource) validateSuricata() (SecuritySource, error) {
	given := s.Settings
	types, err := canonicalEventTypes(given.EventTypes)
	if err != nil {
		return s, err
	}
	s.Settings = SecuritySourceSettings{Access: given.Access, EventTypes: types}
	switch given.Access {
	case SuricataFile:
		file := given.Path
		if !printable(file, maxSourcePathBytes) || !path.IsAbs(file) || path.Clean(file) != file || file == "/" {
			return s, invalidSource("path must be an absolute path without . nor .., %d bytes at most", maxSourcePathBytes)
		}
		s.Settings.Path = file
		return s, nil
	case SuricataSyslog:
		return s.validateSyslog(given)
	}
	return s, invalidSource("access must be file or syslog")
}

func canonicalEventTypes(given []SecurityEventKind) ([]SecurityEventKind, error) {
	var types []SecurityEventKind
	for _, known := range SuricataEventTypes {
		if slices.Contains(given, known) {
			types = append(types, known)
		}
	}
	if len(types) != len(given) {
		return nil, invalidSource("eventTypes must be distinct values among anomaly, dns, http, tls, flow and stats")
	}
	return types, nil
}

func (s SecuritySource) validateSyslog(given SecuritySourceSettings) (SecuritySource, error) {
	p := &s.Settings
	p.Protocol, p.Port = given.Protocol, given.Port
	if !slices.Contains([]SyslogProtocol{SyslogTLS, SyslogTCP, SyslogUDP}, p.Protocol) {
		return s, invalidSource("protocol must be tls, tcp or udp")
	}
	if p.Port < MinSyslogPort || p.Port > 65535 {
		return s, invalidSource("port must be %d to 65535", MinSyslogPort)
	}
	for _, sender := range given.Senders {
		prefix, ok := ParseSender(sender)
		if !ok {
			return s, invalidSource("senders must be IP addresses or ranges like 192.0.2.0/24, not every address")
		}
		if text := formatSender(prefix); !slices.Contains(p.Senders, text) {
			p.Senders = append(p.Senders, text)
		}
	}
	if len(p.Senders) == 0 || len(p.Senders) > MaxSourceSenders {
		return s, invalidSource("senders must hold 1 to %d addresses or ranges", MaxSourceSenders)
	}
	if p.Protocol != SyslogTLS {
		return s, nil
	}
	p.Certificate, p.CACertificate = strings.TrimSpace(given.Certificate), strings.TrimSpace(given.CACertificate)
	if len(p.Certificate) > maxCACertificateBytes || !validCertificates(p.Certificate) {
		return s, invalidSource("certificate must hold PEM certificates only, %d bytes at most", maxCACertificateBytes)
	}
	if p.CACertificate != "" && (len(p.CACertificate) > maxCACertificateBytes || !validCertificates(p.CACertificate)) {
		return s, invalidSource("caCertificate must hold PEM certificates only, %d bytes at most", maxCACertificateBytes)
	}
	return s, nil
}

// ValidCertificateName reports whether a certificate can be made for name: an
// IP address or a host name.
func ValidCertificateName(name string) bool {
	if address, err := netip.ParseAddr(name); err == nil {
		return address.Zone() == "" && !address.IsUnspecified() && !address.IsMulticast()
	}
	if name == "" || len(name) > 253 {
		return false
	}
	for label := range strings.SplitSeq(name, ".") {
		if label == "" || len(label) > 63 || strings.Trim(label, "-") != label ||
			strings.Trim(label, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-") != "" {
			return false
		}
	}
	return true
}

// ParseSender reads an address or a range allowed to send; false for
// anything else and for a range that holds every address.
func ParseSender(value string) (netip.Prefix, bool) {
	value = strings.TrimSpace(value)
	if address, err := netip.ParseAddr(value); err == nil {
		address = address.Unmap()
		if address.Zone() != "" || address.IsUnspecified() || address.IsMulticast() {
			return netip.Prefix{}, false
		}
		return netip.PrefixFrom(address, address.BitLen()), true
	}
	prefix, err := netip.ParsePrefix(value)
	if err != nil || prefix.Bits() == 0 || prefix.Addr().Is4In6() {
		return netip.Prefix{}, false
	}
	return prefix.Masked(), true
}

func formatSender(prefix netip.Prefix) string {
	if prefix.IsSingleIP() {
		return prefix.Addr().String()
	}
	return prefix.String()
}

// CertificateExpiresAt is the term of the certificate shown to the senders,
// nil for a source without one.
func (s SecuritySource) CertificateExpiresAt() *time.Time {
	block, _ := pem.Decode([]byte(s.Settings.Certificate))
	if block == nil {
		return nil
	}
	certificate, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil
	}
	expires := certificate.NotAfter.UTC()
	return &expires
}

// Keeps reports whether the source keeps the events of a type.
func (s SecuritySource) Keeps(kind SecurityEventKind) bool {
	return kind == EventAlert || slices.Contains(s.Settings.EventTypes, kind)
}

// SuricataSeverity translates the severity of a signature: 1 is the highest
// number of Suricata. Critical comes only from the rule itself, which states
// it in its metadata; without a severity, there is none.
func SuricataSeverity(severity *int, stated string) SecuritySeverity {
	switch {
	case strings.EqualFold(stated, "critical"):
		return SeverityCritical
	case severity == nil || *severity < 1:
		return SeverityNone
	case *severity == 1:
		return SeverityHigh
	case *severity == 2:
		return SeverityMedium
	case *severity == 3:
		return SeverityLow
	}
	return SeverityInfo
}
