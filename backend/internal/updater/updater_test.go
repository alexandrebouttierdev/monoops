package updater

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"monoops/backend/internal/domain"
	"monoops/backend/internal/releasesign"
	"monoops/backend/internal/updatejob"

	"github.com/google/uuid"
)

const newDirectory = "monoops_3.3.0_linux_amd64"

var target = domain.Version{Major: 3, Minor: 3}

type entry struct {
	name, content string
	mode          int64
	kind          byte
	link          string
}

// payload is a complete archive of 3.3.0, which adds a unit.
func payload() []entry {
	return []entry{
		{name: newDirectory + "/", kind: tar.TypeDir, mode: 0o755},
		{name: newDirectory + "/install.sh", content: "#!/bin/bash", mode: 0o755},
		{name: newDirectory + "/bin/monoops", content: "3.3.0", mode: 0o755},
		{name: newDirectory + "/bin/monoops-updater", content: "updater 3.3.0", mode: 0o755},
		{name: newDirectory + "/bin/monoops-backup-runner", content: "runner 3.3.0", mode: 0o755},
		{name: newDirectory + "/frontend/dist/index.html", content: "interface 3.3.0", mode: 0o644},
		{name: newDirectory + "/deployments/systemd/monoops.service", content: "unit 3.3.0", mode: 0o644},
		{name: newDirectory + "/deployments/systemd/monoops-new.service", content: "new unit", mode: 0o644},
	}
}

func archive(t *testing.T, entries []entry) []byte {
	t.Helper()
	var buffer bytes.Buffer
	compressed := gzip.NewWriter(&buffer)
	writer := tar.NewWriter(compressed)
	for _, e := range entries {
		kind := e.kind
		if kind == 0 {
			kind = tar.TypeReg
		}
		if err := writer.WriteHeader(&tar.Header{Name: e.name, Typeflag: kind, Mode: e.mode, Size: int64(len(e.content)), Linkname: e.link}); err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(writer, e.content); err != nil {
			t.Fatal(err)
		}
	}
	if err := errors.Join(writer.Close(), compressed.Close()); err != nil {
		t.Fatal(err)
	}
	return buffer.Bytes()
}

// fakeReleases serves the files of one release.
type fakeReleases struct {
	latest domain.Version
	files  map[string][]byte
	err    error
}

func (f *fakeReleases) Latest(context.Context) (domain.Release, error) {
	return domain.Release{Version: f.latest}, f.err
}

func (f *fakeReleases) Download(_ context.Context, version domain.Version, name string, limit int64, destination io.Writer) error {
	content, ok := f.files[name]
	if version != f.latest || !ok || int64(len(content)) > limit {
		return fmt.Errorf("%w: %s", domain.ErrReleaseInvalid, name)
	}
	_, err := destination.Write(content)
	return err
}

// machine is an installed 3.2.4 below a temporary root. It plays install.sh,
// systemd and the Manager: the version that answers is the content of the
// installed program.
type machine struct {
	t       *testing.T
	root    string
	config  Config
	running bool
	calls   []string
	// broken is the version that never gets ready.
	broken     string
	installErr error
	// onInstall runs once the files are replaced.
	onInstall func()
	stopErr   error
	restarts  int
	releases  *fakeReleases
	keys      []ed25519.PublicKey
	private   string
	free      uint64
}

func (m *machine) path(name string) string { return filepath.Join(m.root, name) }

func (m *machine) write(name, content string, mode os.FileMode) {
	m.t.Helper()
	if err := os.MkdirAll(filepath.Dir(m.path(name)), 0o755); err != nil {
		m.t.Fatal(err)
	}
	if err := os.WriteFile(m.path(name), []byte(content), mode); err != nil {
		m.t.Fatal(err)
	}
}

func (m *machine) read(name string) string {
	content, err := os.ReadFile(m.path(name))
	if err != nil {
		return "(absent)"
	}
	return string(content)
}

func (m *machine) execute(statement string) {
	m.t.Helper()
	db, err := sql.Open("sqlite", "file:"+m.config.DatabasePath+"?_pragma=journal_mode(WAL)")
	if err != nil {
		m.t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	if _, err := db.Exec(statement); err != nil {
		m.t.Fatal(err)
	}
}

func (m *machine) schema() string {
	m.t.Helper()
	db, err := sql.Open("sqlite", "file:"+m.config.DatabasePath+"?mode=ro")
	if err != nil {
		m.t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	var tables string
	if err := db.QueryRow("SELECT group_concat(name) FROM sqlite_master WHERE type = 'table'").Scan(&tables); err != nil {
		m.t.Fatal(err)
	}
	return tables
}

func newMachine(t *testing.T) *machine {
	t.Helper()
	root := t.TempDir()
	m := &machine{t: t, root: root, running: true, free: 10 << 30}
	m.config = Config{
		Version: "3.2.4", Arch: "amd64", Root: root, StateDir: m.path("var/lib/monoops-update"),
		RequestPath: m.path("var/lib/monoops-update/request.json"), StatusPath: m.path("var/lib/monoops-update/status.json"),
		DatabasePath: m.path("var/lib/monoops/monoops.db"),
	}
	m.write("usr/local/bin/monoops", "3.2.4", 0o755)
	m.write("usr/local/bin/monoops-updater", "updater 3.2.4", 0o755)
	m.write("usr/local/bin/other", "other program", 0o755)
	m.write("etc/systemd/system/monoops.service", "unit 3.2.4", 0o644)
	m.write("etc/systemd/system/monoops.service.d/override.conf", "administrator", 0o644)
	m.write("etc/polkit-1/rules.d/50-monoops-update.rules", "rule 3.2.4", 0o644)
	m.write("opt/monoops/frontend/dist/index.html", "interface 3.2.4", 0o644)
	m.write("opt/monoops/frontend/dist/assets/old.js", "old", 0o644)
	m.write("etc/monoops/manager.yaml", "configuration", 0o644)
	m.write("var/lib/monoops-update/.keep", "", 0o600)
	m.write("var/lib/monoops/.keep", "", 0o600)
	m.execute("CREATE TABLE measures (value INTEGER)")
	if err := os.Chmod(m.config.DatabasePath, 0o600); err != nil {
		t.Fatal(err)
	}
	public, private, err := releasesign.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	m.private = private
	if m.keys, err = releasesign.ParseKeys(public); err != nil {
		t.Fatal(err)
	}
	m.publish(archive(t, payload()))
	if err := updatejob.WriteRequest(m.config.RequestPath, domain.UpdateRequest{ID: uuid.New(), Target: target, Actor: "admin", RequestedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	return m
}

// publish signs a release of the given archive.
func (m *machine) publish(content []byte) {
	m.t.Helper()
	checksums := []byte(fmt.Sprintf("%064d  monoops_3.3.0_linux_arm64.tar.gz\n%x  %s.tar.gz\n", 0, sha256.Sum256(content), newDirectory))
	signature, _, err := releasesign.Sign(m.private, checksums)
	if err != nil {
		m.t.Fatal(err)
	}
	m.releases = &fakeReleases{latest: target, files: map[string][]byte{
		newDirectory + ".tar.gz": content, "SHA256SUMS": checksums, "SHA256SUMS.sig": signature,
	}}
}

func (m *machine) Install(ctx context.Context, directory string) error {
	m.calls = append(m.calls, "install")
	for source, installed := range map[string]string{
		"bin/monoops": "usr/local/bin/monoops", "bin/monoops-updater": "usr/local/bin/monoops-updater",
		"deployments/systemd/monoops.service":     "etc/systemd/system/monoops.service",
		"deployments/systemd/monoops-new.service": "etc/systemd/system/monoops-new.service",
		"frontend/dist/index.html":                "opt/monoops/frontend/dist/index.html",
	} {
		content, err := os.ReadFile(filepath.Join(directory, source))
		if err != nil {
			return err
		}
		m.write(installed, string(content), 0o755)
	}
	if err := os.Remove(m.path("opt/monoops/frontend/dist/assets/old.js")); err != nil {
		return err
	}
	if m.installErr != nil {
		return m.installErr
	}
	// The new Manager migrates the database when it starts.
	m.execute("CREATE TABLE migrated (value INTEGER)")
	if m.onInstall != nil {
		m.onInstall()
	}
	return ctx.Err()
}

func (m *machine) Stop(context.Context) error {
	m.calls, m.running = append(m.calls, "stop"), false
	return m.stopErr
}

func (m *machine) Start(context.Context) error {
	m.calls, m.running = append(m.calls, "start"), true
	return nil
}

func (m *machine) State(context.Context) (ServiceState, error) {
	return ServiceState{Failed: !m.running, Restarts: m.restarts}, nil
}

func (m *machine) Probe(context.Context) (Health, error) {
	version := m.read("usr/local/bin/monoops")
	if !m.running {
		return Health{}, errors.New("connection refused")
	}
	if version == m.broken {
		return Health{Version: version, Database: "unavailable"}, nil
	}
	return Health{Version: version, Database: "ok"}, nil
}

func (m *machine) update(ctx context.Context) (domain.UpdateRun, error) {
	m.t.Helper()
	u := New(m.config, m.releases, m, m, m, m.keys, m.t.Logf)
	u.waits = waits{poll: time.Millisecond, answer: 200 * time.Millisecond, database: 50 * time.Millisecond, restarts: 3}
	u.free = func(string) (uint64, error) { return m.free, nil }
	runErr := u.Run(ctx)
	request, err := updatejob.ReadRequest(m.config.RequestPath)
	if err != nil || request == nil {
		m.t.Fatalf("request: %v, %v", request, err)
	}
	run, err := updatejob.ReadStatus(m.config.StatusPath, *request)
	if err != nil || run == nil {
		m.t.Fatalf("status: %v, %v", run, err)
	}
	if run.FinishedAt == nil || run.State == domain.UpdateRunning {
		m.t.Errorf("the run must be finished: %+v", run)
	}
	if _, err := os.Stat(filepath.Join(m.config.StateDir, "work")); !errors.Is(err, os.ErrNotExist) {
		m.t.Error("the download must be removed")
	}
	return *run, runErr
}

// expectPrevious checks that 3.2.4 is back exactly as it was.
func (m *machine) expectPrevious() {
	m.t.Helper()
	for name, want := range map[string]string{
		"usr/local/bin/monoops": "3.2.4", "usr/local/bin/monoops-updater": "updater 3.2.4", "usr/local/bin/other": "other program",
		"etc/systemd/system/monoops.service": "unit 3.2.4", "etc/systemd/system/monoops-new.service": "(absent)",
		"etc/systemd/system/monoops.service.d/override.conf": "administrator",
		"etc/polkit-1/rules.d/50-monoops-update.rules":       "rule 3.2.4",
		"opt/monoops/frontend/dist/index.html":               "interface 3.2.4",
		"opt/monoops/frontend/dist/assets/old.js":            "old", "etc/monoops/manager.yaml": "configuration",
	} {
		if got := m.read(name); got != want {
			m.t.Errorf("%s = %q, want %q", name, got, want)
		}
	}
	if got := m.schema(); got != "measures" {
		m.t.Errorf("tables = %s, want the database of 3.2.4", got)
	}
	if info, err := os.Stat(m.config.DatabasePath); err != nil || info.Mode().Perm() != 0o600 {
		m.t.Errorf("database mode = %v, %v", info.Mode(), err)
	}
	if !m.running {
		m.t.Error("the service must run")
	}
}

func TestUpdate(t *testing.T) {
	m := newMachine(t)
	run, err := m.update(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if run.State != domain.UpdateSucceeded || run.Stage != domain.UpdateRestart || run.From != "3.2.4" || run.Failure != "" || run.Rollback != "" {
		t.Errorf("run = %+v", run)
	}
	if m.read("usr/local/bin/monoops") != "3.3.0" || m.schema() != "measures,migrated" {
		t.Errorf("installed %s with %s", m.read("usr/local/bin/monoops"), m.schema())
	}
	// The previous version stays at hand, for root only.
	if m.read("var/lib/monoops-update/previous/files/usr/local/bin/monoops") != "3.2.4" {
		t.Error("the previous program must be kept")
	}
	if info, err := os.Stat(filepath.Join(m.config.StateDir, "previous")); err != nil || info.Mode().Perm() != 0o700 {
		t.Errorf("previous: %v, %v", info, err)
	}
}

// Nothing may change on the machine before the release is authenticated and
// the previous version saved.
func TestUpdateStopsBeforeAnyChange(t *testing.T) {
	sign := func(m *machine, checksums string) {
		signature, _, err := releasesign.Sign(m.private, []byte(checksums))
		if err != nil {
			t.Fatal(err)
		}
		m.releases.files["SHA256SUMS"], m.releases.files["SHA256SUMS.sig"] = []byte(checksums), signature
	}
	for name, test := range map[string]struct {
		change func(*machine)
		want   domain.UpdateFailure
	}{
		"GitHub unreachable":   {func(m *machine) { m.releases.err = domain.ErrReleaseUnreachable }, domain.UpdateFailureNetwork},
		"newer release since":  {func(m *machine) { m.releases.latest = domain.Version{Major: 3, Minor: 4} }, domain.UpdateFailureVersion},
		"already installed":    {func(m *machine) { m.config.Version = "3.3.0" }, domain.UpdateFailureRequest},
		"older than installed": {func(m *machine) { m.config.Version = "3.10.0" }, domain.UpdateFailureRequest},
		"development build":    {func(m *machine) { m.config.Version = "dev" }, domain.UpdateFailureRequest},
		"no signature":         {func(m *machine) { delete(m.releases.files, "SHA256SUMS.sig") }, domain.UpdateFailureSignature},
		"signature of another key": {func(m *machine) {
			_, private, err := releasesign.GenerateKey()
			if err != nil {
				t.Fatal(err)
			}
			m.private = private
			m.publish(archive(t, payload()))
		}, domain.UpdateFailureSignature},
		"no trusted key": {func(m *machine) { m.keys = nil }, domain.UpdateFailureSignature},
		"checksums changed after the signature": {func(m *machine) {
			m.releases.files["SHA256SUMS"] = append(m.releases.files["SHA256SUMS"], '\n')
		}, domain.UpdateFailureSignature},
		"archive changed": {func(m *machine) {
			m.releases.files[newDirectory+".tar.gz"] = archive(t, append(payload(), entry{name: newDirectory + "/extra", content: "x"}))
		}, domain.UpdateFailureChecksum},
		"signed list of an older release": {func(m *machine) {
			sign(m, strings.ReplaceAll(string(m.releases.files["SHA256SUMS"]), "3.3.0", "3.1.0"))
		}, domain.UpdateFailureChecksum},
		"disk full":       {func(m *machine) { m.free = 100 << 20 }, domain.UpdateFailureDisk},
		"database absent": {func(m *machine) { m.config.DatabasePath += ".other" }, domain.UpdateFailureBackup},
	} {
		t.Run(name, func(t *testing.T) {
			m := newMachine(t)
			test.change(m)
			run, err := m.update(context.Background())
			if err == nil || run.State != domain.UpdateFailed || run.Failure != test.want || run.Rollback != domain.RollbackNone || run.Message == "" {
				t.Errorf("run = %+v, %v; want %s", run, err, test.want)
			}
			if len(m.calls) != 0 {
				t.Errorf("the service was touched: %v", m.calls)
			}
			m.config.DatabasePath = m.path("var/lib/monoops/monoops.db")
			m.expectPrevious()
		})
	}
}

func TestUpdateRefusesUnsafeArchives(t *testing.T) {
	for name, extra := range map[string]entry{
		"parent path":       {name: newDirectory + "/../../../etc/cron.d/x", content: "x"},
		"absolute path":     {name: "/etc/cron.d/x", content: "x"},
		"another directory": {name: "other/x", content: "x"},
		"symbolic link":     {name: newDirectory + "/bin/link", kind: tar.TypeSymlink, link: "/etc/shadow"},
		"hard link":         {name: newDirectory + "/bin/link", kind: tar.TypeLink, link: "/etc/shadow"},
		"device":            {name: newDirectory + "/bin/device", kind: tar.TypeChar},
		"twice the file":    {name: newDirectory + "/install.sh", content: "other"},
	} {
		t.Run(name, func(t *testing.T) {
			m := newMachine(t)
			m.publish(archive(t, append(payload(), extra)))
			run, err := m.update(context.Background())
			if err == nil || run.Failure != domain.UpdateFailureArchive || len(m.calls) != 0 {
				t.Errorf("run = %+v, %v, calls %v", run, err, m.calls)
			}
			m.expectPrevious()
		})
	}
	t.Run("incomplete", func(t *testing.T) {
		m := newMachine(t)
		m.publish(archive(t, payload()[:4]))
		if run, err := m.update(context.Background()); err == nil || run.Failure != domain.UpdateFailureArchive {
			t.Errorf("run = %+v, %v", run, err)
		}
	})
}

func TestUpdateRollsBack(t *testing.T) {
	for name, test := range map[string]struct {
		change func(*machine)
		want   domain.UpdateFailure
	}{
		"install.sh fails":            {func(m *machine) { m.installErr = errors.New("exit status 1: compte absent") }, domain.UpdateFailureInstall},
		"the database cannot be read": {func(m *machine) { m.broken = "3.3.0" }, domain.UpdateFailureHealth},
		"the service does not start":  {func(m *machine) { m.onInstall = func() { m.running = false } }, domain.UpdateFailureHealth},
		"the service keeps restarting": {func(m *machine) {
			m.broken = "3.3.0"
			m.onInstall = func() { m.restarts = 3 }
		}, domain.UpdateFailureHealth},
	} {
		t.Run(name, func(t *testing.T) {
			m := newMachine(t)
			test.change(m)
			run, err := m.update(context.Background())
			if err == nil || run.State != domain.UpdateFailed || run.Failure != test.want || run.Rollback != domain.RollbackDone || run.Stage != domain.UpdateRollback {
				t.Errorf("run = %+v, %v", run, err)
			}
			m.expectPrevious()
		})
	}
}

// systemd stopping the unit must not leave half of a version.
func TestUpdateRollsBackWhenItIsStopped(t *testing.T) {
	m := newMachine(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	m.onInstall = cancel
	run, err := m.update(ctx)
	if err == nil || run.Failure != domain.UpdateFailureInterrupted || run.Rollback != domain.RollbackDone {
		t.Errorf("run = %+v, %v", run, err)
	}
	m.expectPrevious()
}

func TestUpdateReportsAFailedRollback(t *testing.T) {
	m := newMachine(t)
	m.installErr, m.stopErr = errors.New("exit status 1"), errors.New("systemd is unreachable")
	run, err := m.update(context.Background())
	if err == nil || run.Rollback != domain.RollbackFailed || !strings.Contains(run.Message, "systemd is unreachable") {
		t.Errorf("run = %+v, %v", run, err)
	}
}

func TestUpdateNeedsARequestAndTheLock(t *testing.T) {
	m := newMachine(t)
	u := New(m.config, m.releases, m, m, m, m.keys, t.Logf)
	unlock, err := u.lock()
	if err != nil {
		t.Fatal(err)
	}
	if err := u.Run(context.Background()); err == nil || !strings.Contains(err.Error(), "another update") {
		t.Errorf("a second updater: %v", err)
	}
	unlock()
	if err := os.Remove(m.config.RequestPath); err != nil {
		t.Fatal(err)
	}
	if err := u.Run(context.Background()); err == nil || len(m.calls) != 0 {
		t.Errorf("without a request: %v, %v", err, m.calls)
	}
}

// A progress file of another format must not block the updates.
func TestUpdateReplacesAnUnreadableProgress(t *testing.T) {
	m := newMachine(t)
	m.write("var/lib/monoops-update/status.json", `{"version":99}`, 0o640)
	if run, err := m.update(context.Background()); err != nil || run.State != domain.UpdateSucceeded {
		t.Errorf("run = %+v, %v", run, err)
	}
}

// Starting the unit again, by hand or from the monoops account, must not
// replay a request that already had its answer.
func TestUpdateIsDoneOnce(t *testing.T) {
	m := newMachine(t)
	m.broken = "3.3.0"
	first, err := m.update(context.Background())
	if err == nil {
		t.Fatal("the first update must fail")
	}
	calls := len(m.calls)
	again, err := m.update(context.Background())
	if err == nil || !strings.Contains(err.Error(), "already") {
		t.Errorf("got %v", err)
	}
	if len(m.calls) != calls {
		t.Errorf("the service was touched: %v", m.calls[calls:])
	}
	if !again.StartedAt.Equal(first.StartedAt) || again.Failure != first.Failure || again.Rollback != first.Rollback {
		t.Errorf("the first result must stay: %+v, want %+v", again, first)
	}
}
