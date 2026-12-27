package domain

import (
	"cmp"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"time"

	"github.com/google/uuid"
)

// Version is a release version, MAJOR.MINOR.PATCH (scripts/release).
type Version struct{ Major, Minor, Patch int }

// Bounded digits, no leading zero: each number fits an int.
var versionPattern = regexp.MustCompile(`^(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})$`)

var ErrInvalidVersion = errors.New("version must be MAJOR.MINOR.PATCH")

// ParseVersion reads a version without its "v" prefix.
func ParseVersion(text string) (Version, error) {
	match := versionPattern.FindStringSubmatch(text)
	if match == nil {
		return Version{}, ErrInvalidVersion
	}
	var numbers [3]int
	for i, digits := range match[1:] {
		number, err := strconv.Atoi(digits)
		if err != nil {
			return Version{}, ErrInvalidVersion
		}
		numbers[i] = number
	}
	return Version{Major: numbers[0], Minor: numbers[1], Patch: numbers[2]}, nil
}

func (v Version) String() string { return fmt.Sprintf("%d.%d.%d", v.Major, v.Minor, v.Patch) }

// Compare orders two versions: negative when v is older than other.
func (v Version) Compare(other Version) int {
	return cmp.Or(cmp.Compare(v.Major, other.Major), cmp.Compare(v.Minor, other.Minor), cmp.Compare(v.Patch, other.Patch))
}

// Files of a release besides its archives (scripts/release/build.sh).
const (
	ReleaseChecksums = "SHA256SUMS"
	ReleaseSignature = "SHA256SUMS.sig"
)

// ReleaseDirectory is the single directory at the root of an archive.
func ReleaseDirectory(version Version, arch string) string {
	return fmt.Sprintf("monoops_%s_linux_%s", version, arch)
}

// ReleaseArchive names the archive of a version for an architecture.
func ReleaseArchive(version Version, arch string) string {
	return ReleaseDirectory(version, arch) + ".tar.gz"
}

// Release is a stable release published on GitHub.
type Release struct {
	Version     Version
	PublishedAt time.Time
	// Notes is plain text written by the project: never rendered as HTML.
	Notes string
	URL   string
	// Assets are the names of the published files.
	Assets []string
}

// InstallableOn reports whether the release has an archive for the
// architecture and signed checksums.
func (r Release) InstallableOn(arch string) bool {
	for _, name := range []string{ReleaseArchive(r.Version, arch), ReleaseChecksums, ReleaseSignature} {
		if !slices.Contains(r.Assets, name) {
			return false
		}
	}
	return true
}

var (
	// ErrReleaseUnreachable: GitHub did not answer.
	ErrReleaseUnreachable = errors.New("the release source is unreachable")
	// ErrReleaseRateLimited: GitHub refuses more requests from this address.
	ErrReleaseRateLimited = errors.New("the release source refuses more requests for now")
	// ErrReleaseInvalid: the answer is not a stable release of MonoOps.
	ErrReleaseInvalid = errors.New("the release source sent an invalid release")

	ErrUpdateDisabled = errors.New("updates from the interface are disabled")
	// ErrUpdaterUnavailable: the unit, polkit or systemd is missing.
	ErrUpdaterUnavailable = errors.New("the update service is unavailable")
	// ErrUpdateNotAllowed: polkit refused to start the unit.
	ErrUpdateNotAllowed = errors.New("polkit refused to start the update")
	// ErrNoUpdate: the release is not newer, or cannot be installed here.
	ErrNoUpdate = errors.New("no newer release can be installed")
	// ErrUpdateVersionChanged: another release was published since.
	ErrUpdateVersionChanged = errors.New("the confirmed version is no longer the latest release")
	// ErrUpdateConfirmation: a major version needs its number typed.
	ErrUpdateConfirmation = errors.New("the confirmation does not match the version")
)

// UpdaterReason tells why an update cannot start from the interface; empty
// when it can.
type UpdaterReason string

const (
	UpdaterReady         UpdaterReason = ""
	UpdaterDisabled      UpdaterReason = "disabled"
	UpdaterDevelopment   UpdaterReason = "development_build"
	UpdaterNotInstalled  UpdaterReason = "not_installed"
	UpdaterPolkitMissing UpdaterReason = "polkit_missing"
	UpdaterNoSystemd     UpdaterReason = "systemd_unavailable"
	// UpdaterContainer: the image is replaced by Docker, on the machine.
	UpdaterContainer UpdaterReason = "container"
)

// UpdateState is where an update stands.
type UpdateState string

const (
	UpdateRunning   UpdateState = "running"
	UpdateSucceeded UpdateState = "succeeded"
	UpdateFailed    UpdateState = "failed"
)

// UpdateStage is a step of monoops-updater, in order.
type UpdateStage string

const (
	UpdateStarting UpdateStage = "starting"
	UpdateDownload UpdateStage = "download"
	UpdateVerify   UpdateStage = "verify"
	UpdateBackup   UpdateStage = "backup"
	UpdateInstall  UpdateStage = "install"
	UpdateRestart  UpdateStage = "restart"
	UpdateRollback UpdateStage = "rollback"
)

// UpdateFailure is the cause of a failed update.
type UpdateFailure string

const (
	UpdateFailureInterrupted UpdateFailure = "interrupted"
	UpdateFailureRequest     UpdateFailure = "invalid_request"
	UpdateFailureNetwork     UpdateFailure = "release_unreachable"
	UpdateFailureVersion     UpdateFailure = "version_changed"
	UpdateFailureSignature   UpdateFailure = "invalid_signature"
	UpdateFailureChecksum    UpdateFailure = "invalid_checksum"
	UpdateFailureArchive     UpdateFailure = "invalid_archive"
	UpdateFailureDisk        UpdateFailure = "not_enough_space"
	UpdateFailureBackup      UpdateFailure = "backup_failed"
	UpdateFailureInstall     UpdateFailure = "install_failed"
	UpdateFailureHealth      UpdateFailure = "new_version_unhealthy"
)

// RollbackState tells what became of the previous version; empty when the
// failure happened before anything was replaced.
type RollbackState string

const (
	RollbackNone   RollbackState = ""
	RollbackDone   RollbackState = "done"
	RollbackFailed RollbackState = "failed"
)

// UpdateRequest is what the Manager hands to monoops-updater. Only ID and
// Target are used there; the actor stays for the audit of the outcome.
type UpdateRequest struct {
	ID          uuid.UUID
	Target      Version
	Actor       string
	RequestID   string
	RequestedAt time.Time
}

// UpdateRun is the last update requested from the interface.
type UpdateRun struct {
	Request  UpdateRequest
	From     string
	State    UpdateState
	Stage    UpdateStage
	Failure  UpdateFailure
	Rollback RollbackState
	// Message is a technical detail in English, bounded.
	Message    string
	StartedAt  time.Time
	FinishedAt *time.Time
}

// updateStartGrace is how long systemd may take to start the unit.
const updateStartGrace = 20 * time.Second

// ResolveUpdateRun reads the last update from its request, the progress
// written by monoops-updater (nil when there is none for this request) and
// whether the unit runs. A run without its unit was interrupted: a power
// cut, or a unit that could not start.
func ResolveUpdateRun(request UpdateRequest, progress *UpdateRun, unitActive bool, now time.Time) UpdateRun {
	run := UpdateRun{Request: request, State: UpdateRunning, Stage: UpdateStarting, StartedAt: request.RequestedAt}
	if progress != nil {
		run = *progress
		run.Request = request
	}
	starting := progress == nil && now.Sub(request.RequestedAt) < updateStartGrace
	if run.State == UpdateRunning && !unitActive && !starting {
		run.State, run.Failure = UpdateFailed, UpdateFailureInterrupted
	}
	return run
}
