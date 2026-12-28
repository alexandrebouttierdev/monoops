// Package eventjson cleans the original JSON of a security event before it
// is stored: what may hold a secret is masked and long texts are cut.
package eventjson

import (
	"strings"

	"monoops/backend/internal/domain"
)

// masked replaces what is never stored; the interface shows it as is.
const masked = "[masqué]"

// sensitiveKeys are parts of the names whose value is never stored.
var sensitiveKeys = []string{"password", "passwd", "secret", "token", "cookie", "authorization", "api_key", "apikey", "body", "http_args"}

// Clean returns a copy of a decoded JSON value that can be stored.
func Clean(value any) any {
	switch v := value.(type) {
	case map[string]any:
		out := make(map[string]any, len(v))
		hidden := pairIsSensitive(v)
		for key, element := range v {
			if sensitive(key) || (hidden && (key == "value" || key == "command_data")) {
				element = masked
			}
			out[domain.CleanSecurityText(key, domain.MaxSecurityFieldBytes)] = Clean(element)
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i, element := range v {
			out[i] = Clean(element)
		}
		return out
	case string:
		return domain.CleanSecurityText(MaskQuery(v), domain.MaxSecurityMessageBytes)
	}
	return value
}

// pairIsSensitive looks at the name of a value written apart from it:
// CrowdSec writes its metadata as {"key", "value"}, Suricata the headers as
// {"name", "value"} and the FTP commands as {"command", "command_data"}.
func pairIsSensitive(object map[string]any) bool {
	for _, field := range []string{"key", "name"} {
		if name, ok := object[field].(string); ok && sensitive(name) {
			return true
		}
	}
	command, _ := object["command"].(string)
	return strings.EqualFold(command, "PASS")
}

func sensitive(name string) bool {
	name = strings.ToLower(name)
	// The community of SNMP is a password; community_id identifies a flow.
	if name == "community" {
		return true
	}
	for _, part := range sensitiveKeys {
		if strings.Contains(name, part) {
			return true
		}
	}
	return false
}

// MaskQuery drops the parameters of a URL or of a request path: they often
// carry a token.
func MaskQuery(text string) string {
	at := strings.IndexByte(text, '?')
	if at < 0 || !strings.Contains(text[:at], "/") {
		return text
	}
	rest := ""
	if end := strings.IndexAny(text[at:], " \"'"); end >= 0 {
		rest = text[at+end:]
	}
	return text[:at] + "?" + masked + rest
}
