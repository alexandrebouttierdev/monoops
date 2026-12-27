// Package updatejob is the contract between the Manager and
// monoops-updater, run as root by monoops-update.service: the request the
// Manager writes and the progress the updater writes
// (SPEC_ADMINISTRATION.md § 8 quater). Nothing in the request is a command,
// a path or an address.
package updatejob

import (
	"errors"
	"fmt"
	"os"
	"time"
	"unicode/utf8"

	"monoops/backend/internal/domain"
	"monoops/backend/internal/jsonfile"

	"github.com/google/uuid"
)

// Paths of the deployment (deployments/tmpfiles/monoops-update.conf).
const (
	DefaultRequestPath = "/var/lib/monoops-update/request/request.json"
	DefaultStatusPath  = "/var/lib/monoops-update/status/status.json"
)

const (
	formatVersion = 1
	maxFileBytes  = 16 << 10
	// maxMessageBytes bounds the technical detail of a failure.
	maxMessageBytes = 500
	requestMode     = 0o600
	// statusMode lets the group of the Manager read the progress.
	statusMode = 0o640
)

type requestFile struct {
	Version     int       `json:"version"`
	ID          uuid.UUID `json:"id"`
	Target      string    `json:"target"`
	Actor       string    `json:"actor"`
	RequestID   string    `json:"requestId"`
	RequestedAt time.Time `json:"requestedAt"`
}

type statusFile struct {
	Version    int        `json:"version"`
	ID         uuid.UUID  `json:"id"`
	From       string     `json:"from"`
	To         string     `json:"to"`
	State      string     `json:"state"`
	Stage      string     `json:"stage"`
	Failure    string     `json:"failure"`
	Rollback   string     `json:"rollback"`
	Message    string     `json:"message"`
	StartedAt  time.Time  `json:"startedAt"`
	FinishedAt *time.Time `json:"finishedAt"`
}

// WriteRequest stores the request; only the Manager and root can read it.
func WriteRequest(path string, request domain.UpdateRequest) error {
	return jsonfile.WriteAtomic(path, requestFile{
		Version: formatVersion, ID: request.ID, Target: request.Target.String(),
		Actor: request.Actor, RequestID: request.RequestID, RequestedAt: request.RequestedAt.UTC(),
	}, requestMode)
}

// ReadRequest returns the last request, or nil when there never was one.
func ReadRequest(path string) (*domain.UpdateRequest, error) {
	var file requestFile
	if err := jsonfile.ReadStrict(path, maxFileBytes, &file); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	if err := checkFormat(file.Version); err != nil {
		return nil, err
	}
	if file.ID == uuid.Nil {
		return nil, errors.New("the update request has no identifier")
	}
	target, err := domain.ParseVersion(file.Target)
	if err != nil {
		return nil, fmt.Errorf("target of the update request: %w", err)
	}
	return &domain.UpdateRequest{ID: file.ID, Target: target, Actor: file.Actor, RequestID: file.RequestID, RequestedAt: file.RequestedAt}, nil
}

// WriteStatus stores the progress of a run.
func WriteStatus(path string, run domain.UpdateRun) error {
	return jsonfile.WriteAtomic(path, statusFile{
		Version: formatVersion, ID: run.Request.ID, From: run.From, To: run.Request.Target.String(),
		State: string(run.State), Stage: string(run.Stage), Failure: string(run.Failure), Rollback: string(run.Rollback),
		Message: truncate(run.Message), StartedAt: run.StartedAt.UTC(), FinishedAt: run.FinishedAt,
	}, statusMode)
}

// ReadStatus returns the progress of the given request, or nil when the
// updater has written none for it.
func ReadStatus(path string, request domain.UpdateRequest) (*domain.UpdateRun, error) {
	var file statusFile
	if err := jsonfile.ReadStrict(path, maxFileBytes, &file); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	if err := checkFormat(file.Version); err != nil {
		return nil, err
	}
	if file.ID != request.ID {
		return nil, nil
	}
	return &domain.UpdateRun{
		Request: request, From: file.From, State: domain.UpdateState(file.State), Stage: domain.UpdateStage(file.Stage),
		Failure: domain.UpdateFailure(file.Failure), Rollback: domain.RollbackState(file.Rollback), Message: file.Message,
		StartedAt: file.StartedAt, FinishedAt: file.FinishedAt,
	}, nil
}

func checkFormat(version int) error {
	if version != formatVersion {
		return fmt.Errorf("unsupported file version %d", version)
	}
	return nil
}

func truncate(text string) string {
	if len(text) <= maxMessageBytes {
		return text
	}
	end := maxMessageBytes
	for end > 0 && !utf8.RuneStart(text[end]) {
		end--
	}
	return text[:end]
}
