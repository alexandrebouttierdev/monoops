package eventjson

import (
	"encoding/json"
	"strings"
	"testing"

	"monoops/backend/internal/domain"
)

func TestWhatMayHoldASecretIsMasked(t *testing.T) {
	for given, want := range map[string]string{
		`{"a":1,"b":null,"c":[true,"x"]}`:                                   `{"a":1,"b":null,"c":[true,"x"]}`,
		`{"meta":[{"key":"http_args","value":"a=b"}]}`:                      `{"meta":[{"key":"http_args","value":"[masqué]"}]}`,
		`{"headers":[{"name":"Authorization","value":"Bearer x"}]}`:         `{"headers":[{"name":"Authorization","value":"[masqué]"}]}`,
		`{"headers":[{"name":"Host","value":"example.org"}]}`:               `{"headers":[{"name":"Host","value":"example.org"}]}`,
		`{"ftp":{"command":"PASS","command_data":"x"}}`:                     `{"ftp":{"command":"PASS","command_data":"[masqué]"}}`,
		`{"ftp":{"command":"RETR","command_data":"a.txt"}}`:                 `{"ftp":{"command":"RETR","command_data":"a.txt"}}`,
		`{"snmp":{"community":"private"},"community_id":"1:x="}`:            `{"community_id":"1:x=","snmp":{"community":"[masqué]"}}`,
		`{"http":{"url":"/a?token=b","request_body":"x"}}`:                  `{"http":{"request_body":"[masqué]","url":"/a?[masqué]"}}`,
		`{"refer":"https://example.org/a?b=c","question":"really?"}`:        `{"question":"really?","refer":"https://example.org/a?[masqué]"}`,
		`{"Set-Cookie":"a","mqtt":{"connect":{"password":"b","user":"c"}}}`: `{"Set-Cookie":"[masqué]","mqtt":{"connect":{"password":"[masqué]","user":"c"}}}`,
	} {
		var value any
		if err := json.Unmarshal([]byte(given), &value); err != nil {
			t.Fatal(err)
		}
		got, err := json.Marshal(Clean(value))
		if err != nil || string(got) != want {
			t.Errorf("Clean(%s) = (%s, %v), want %s", given, got, err, want)
		}
	}
	long, _ := Clean(strings.Repeat("a", 2*domain.MaxSecurityMessageBytes)).(string)
	if len(long) > domain.MaxSecurityMessageBytes {
		t.Errorf("a text of %d bytes is kept whole", len(long))
	}
}
