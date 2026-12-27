package updatejob

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"monoops/backend/internal/domain"

	"github.com/google/uuid"
)

var request = domain.UpdateRequest{
	ID: uuid.MustParse("6f1c1c1e-3f0e-4a57-9a0e-2f7f5b1f0a11"), Target: domain.Version{Major: 3, Minor: 3}, Actor: "admin",
	RequestID: "host/abc-000001", RequestedAt: time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC),
}

func TestRequestRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "request.json")
	if got, err := ReadRequest(path); got != nil || err != nil {
		t.Fatalf("no request yet: got %v, %v", got, err)
	}
	if err := WriteRequest(path, request); err != nil {
		t.Fatal(err)
	}
	got, err := ReadRequest(path)
	if err != nil || *got != request {
		t.Fatalf("got %+v, %v", got, err)
	}
}

func TestReadRequestRefusesInvalidFiles(t *testing.T) {
	id := `"id":"6f1c1c1e-3f0e-4a57-9a0e-2f7f5b1f0a11"`
	rest := `"actor":"admin","requestId":"r","requestedAt":"2026-12-27T12:00:00Z"}`
	for name, content := range map[string]string{
		"a path as version": `{"version":1,` + id + `,"target":"../../etc",` + rest,
		"another format":    `{"version":2,` + id + `,"target":"3.3.0",` + rest,
		"no identifier":     `{"version":1,"id":"00000000-0000-0000-0000-000000000000","target":"3.3.0",` + rest,
		"an address":        `{"version":1,` + id + `,"target":"3.3.0","url":"https://example.org",` + rest,
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "request.json")
			if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
			if got, err := ReadRequest(path); err == nil {
				t.Errorf("got %+v, want an error", got)
			}
		})
	}
}

func TestStatusRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "status.json")
	finished := request.RequestedAt.Add(time.Minute)
	run := domain.UpdateRun{
		Request: request, From: "3.2.4", State: domain.UpdateFailed, Stage: domain.UpdateRollback,
		Failure: domain.UpdateFailureHealth, Rollback: domain.RollbackDone, Message: strings.Repeat("é", 400),
		StartedAt: request.RequestedAt, FinishedAt: &finished,
	}
	if err := WriteStatus(path, run); err != nil {
		t.Fatal(err)
	}
	got, err := ReadStatus(path, request)
	if err != nil || got == nil {
		t.Fatalf("got %v, %v", got, err)
	}
	if got.State != run.State || got.Rollback != run.Rollback || got.Failure != run.Failure || !got.FinishedAt.Equal(finished) {
		t.Errorf("got %+v", got)
	}
	if len(got.Message) > maxMessageBytes || strings.Trim(got.Message, "é") != "" {
		t.Errorf("the message must be cut between two characters: %q", got.Message)
	}
	other := request
	other.ID = uuid.New()
	if got, err := ReadStatus(path, other); got != nil || err != nil {
		t.Errorf("the progress of another request must be ignored: %v, %v", got, err)
	}
}
