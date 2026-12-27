package domain

import (
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestParseVersion(t *testing.T) {
	for _, text := range []string{"0.0.0", "3.2.4", "10.20.30"} {
		version, err := ParseVersion(text)
		if err != nil || version.String() != text {
			t.Errorf("ParseVersion(%q) = %v, %v", text, version, err)
		}
	}
	for _, text := range []string{"", "dev", "v3.2.4", "3.2", "3.2.4.1", "03.2.4", "3.2.4-rc1", "3.2.4\n", "-1.0.0", "9999999.0.0"} {
		if _, err := ParseVersion(text); err == nil {
			t.Errorf("ParseVersion(%q) must fail", text)
		}
	}
}

func TestCompareVersions(t *testing.T) {
	ordered := []Version{{3, 2, 4}, {3, 2, 10}, {3, 3, 0}, {4, 0, 0}, {10, 0, 0}}
	for i := range ordered {
		for j := range ordered {
			got := ordered[i].Compare(ordered[j])
			if (got < 0) != (i < j) || (got == 0) != (i == j) {
				t.Errorf("%s vs %s = %d", ordered[i], ordered[j], got)
			}
		}
	}
}

func TestReleaseInstallableOn(t *testing.T) {
	release := Release{Version: Version{3, 3, 0}, Assets: []string{"monoops_3.3.0_linux_amd64.tar.gz", "SHA256SUMS", "SHA256SUMS.sig"}}
	if !release.InstallableOn("amd64") {
		t.Error("a signed release with the archive must be installable")
	}
	if release.InstallableOn("arm64") {
		t.Error("a release without the archive of the architecture must not be installable")
	}
	release.Assets = release.Assets[:2]
	if release.InstallableOn("amd64") {
		t.Error("an unsigned release must not be installable")
	}
}

func TestResolveUpdateRun(t *testing.T) {
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	request := UpdateRequest{ID: uuid.New(), Target: Version{3, 3, 0}, RequestedAt: now.Add(-5 * time.Second)}
	old := request
	old.RequestedAt = now.Add(-time.Minute)
	installing := &UpdateRun{State: UpdateRunning, Stage: UpdateInstall}
	done := &UpdateRun{State: UpdateSucceeded, Stage: UpdateRestart}
	for name, test := range map[string]struct {
		request  UpdateRequest
		progress *UpdateRun
		active   bool
		state    UpdateState
		stage    UpdateStage
		failure  UpdateFailure
	}{
		"just requested":            {request, nil, false, UpdateRunning, UpdateStarting, ""},
		"unit started, no progress": {old, nil, true, UpdateRunning, UpdateStarting, ""},
		"unit never started":        {old, nil, false, UpdateFailed, UpdateStarting, UpdateFailureInterrupted},
		"installing":                {old, installing, true, UpdateRunning, UpdateInstall, ""},
		"power cut":                 {old, installing, false, UpdateFailed, UpdateInstall, UpdateFailureInterrupted},
		"finished":                  {old, done, false, UpdateSucceeded, UpdateRestart, ""},
	} {
		t.Run(name, func(t *testing.T) {
			run := ResolveUpdateRun(test.request, test.progress, test.active, now)
			if run.State != test.state || run.Stage != test.stage || run.Failure != test.failure {
				t.Errorf("got %s at %s (%s)", run.State, run.Stage, run.Failure)
			}
			if run.Request.ID != test.request.ID {
				t.Error("the run must keep its request")
			}
		})
	}
}
