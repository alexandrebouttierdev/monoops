package suricata

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"monoops/backend/internal/domain"
)

func eveLine(signature string) string {
	return `{"timestamp":"2026-12-28T08:00:00.000001+0000","event_type":"alert","alert":{"signature":"` + signature + `","severity":2}}` + "\n"
}

func eveLines(prefix string, count int) string {
	var text strings.Builder
	for i := range count {
		text.WriteString(eveLine(fmt.Sprintf("%s%d", prefix, i)))
	}
	return text.String()
}

// machine is a directory standing for the supervised machine, with the
// directory of Suricata opened to MonoOps.
type machine struct {
	t       *testing.T
	root    string
	gateway *Gateway
}

func newMachine(t *testing.T) *machine {
	t.Helper()
	m := &machine{t: t, root: t.TempDir()}
	m.gateway = New(Config{HostRoot: m.root, Directories: []string{"/var/log/suricata"}})
	m.gateway.poll = time.Millisecond
	m.gateway.now = func() time.Time { return readAt }
	if err := os.MkdirAll(m.path(""), 0o750); err != nil {
		t.Fatal(err)
	}
	return m
}

func (m *machine) path(name string) string { return filepath.Join(m.root, "var/log/suricata", name) }

func (m *machine) write(name, text string) {
	m.t.Helper()
	file, err := os.OpenFile(m.path(name), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		m.t.Fatal(err)
	}
	if _, err := file.WriteString(text); err != nil {
		m.t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		m.t.Fatal(err)
	}
}

func (m *machine) rename(from, to string) {
	m.t.Helper()
	if err := os.Rename(m.path(from), m.path(to)); err != nil {
		m.t.Fatal(err)
	}
}

// follower reads a file as the collection does, and may be stopped and
// started again from the last position.
type follower struct {
	*machine
	input    *fileInput
	position string
	counts   domain.IntakeCounts
}

func (m *machine) follow(position string) *follower {
	m.t.Helper()
	source := fileSource("/var/log/suricata/eve.json")
	source.Position = position
	input, err := m.gateway.openFile(source)
	if err != nil {
		m.t.Fatal(err)
	}
	m.t.Cleanup(input.Close)
	return &follower{machine: m, input: input, position: position}
}

func (f *follower) restart() *follower {
	f.input.Close()
	return f.follow(f.position)
}

// titles reads up to the end of the file.
func (f *follower) titles() []string {
	f.t.Helper()
	titles := []string{}
	for range 200 {
		intake, err := f.input.Next(context.Background())
		if err != nil {
			f.t.Fatal(err)
		}
		if intake.Position != "" {
			f.position = intake.Position
		}
		f.counts = f.counts.Add(intake.Counts)
		for _, event := range intake.Events {
			titles = append(titles, event.Title)
		}
		if intake.UpToDate {
			return titles
		}
	}
	f.t.Fatal("the end of the file is never reached")
	return nil
}

func (f *follower) expect(step string, want ...string) {
	f.t.Helper()
	if got := f.titles(); !slices.Equal(got, want) {
		f.t.Errorf("%s: read %q, want %q", step, got, want)
	}
}

func (f *follower) code() domain.SourceErrorCode {
	f.t.Helper()
	_, err := f.input.Next(context.Background())
	var failure *domain.SourceError
	if !errors.As(err, &failure) {
		f.t.Fatalf("Next = %v, want a source error", err)
	}
	return failure.Code
}

func TestANewSourceReadsWhatIsWrittenFromNowOn(t *testing.T) {
	m := newMachine(t)
	m.write("eve.json", eveLine("old")+eveLine("begun")[:40])
	f := m.follow("")
	f.expect("at first")
	if f.position == "" {
		t.Fatal("the position is not kept before the first event")
	}
	m.write("eve.json", eveLine("begun")[40:]+eveLine("a")+eveLine("cut")[:50])
	f.expect("after a write", "a")
	m.write("eve.json", eveLine("cut")[50:])
	f.expect("the line is complete", "cut")
	f = f.restart()
	f.expect("nothing twice")
	if f.counts != (domain.IntakeCounts{}) {
		t.Errorf("counts = %+v", f.counts)
	}
}

func TestTheReadingGoesOnAfterAStop(t *testing.T) {
	m := newMachine(t)
	m.write("eve.json", eveLine("old"))
	f := m.follow("")
	f.expect("at first")
	f.input.Close()
	m.write("eve.json", eveLine("a"))
	f = m.follow(f.position)
	f.expect("written meanwhile", "a")

	// Rotated while MonoOps was stopped: the end of the former file, then
	// the new one.
	f.input.Close()
	m.write("eve.json", eveLine("b"))
	m.rename("eve.json", "eve.json.1")
	m.write("eve.json", eveLine("c"))
	f = m.follow(f.position)
	f.expect("rotated meanwhile", "b", "c")

	// The former file is compressed or gone: only the new one is left.
	f.input.Close()
	if err := os.Remove(m.path("eve.json")); err != nil {
		t.Fatal(err)
	}
	m.write("other.json", eveLine("not ours")) // may take the same inode
	m.write("eve.json", eveLine("d"))
	f = m.follow(f.position)
	f.expect("replaced meanwhile", "d")
	for _, damaged := range []string{"x", "1:2", "a:b:c", "1:-5:a", "1:99999:a"} {
		f.input.Close()
		f = m.follow(damaged)
		f.titles() // no error, no endless reading
	}
}

func TestARotationLosesNothing(t *testing.T) {
	m := newMachine(t)
	m.write("eve.json", "")
	f := m.follow("")
	f.expect("empty file")
	m.write("eve.json", eveLine("a"))
	f.expect("first", "a")

	// logrotate with "create": the new file exists before Suricata is told
	// to use it, and the former one still receives events.
	m.rename("eve.json", "eve.json.1")
	m.write("eve.json.1", eveLine("b"))
	f.expect("renamed", "b")
	m.write("eve.json", "")
	m.write("eve.json.1", eveLine("c"))
	f.expect("created, still empty", "c")
	m.write("eve.json.1", eveLine("d")+eveLine("cut")[:30])
	m.write("eve.json", eveLine("e"))
	f.expect("Suricata moved", "d", "e")
	if f.counts.Unreadable != 1 {
		t.Errorf("counts = %+v, want the line cut short", f.counts)
	}
	m.write("eve.json.1", eveLine("late"))
	f.expect("the former file is left")

	// copytruncate: emptied in place, then filled beyond the position.
	if err := os.Truncate(m.path("eve.json"), 0); err != nil {
		t.Fatal(err)
	}
	f.expect("emptied")
	m.write("eve.json", eveLine("f"))
	f.expect("after", "f")
	if err := os.Truncate(m.path("eve.json"), 0); err != nil {
		t.Fatal(err)
	}
	m.write("eve.json", eveLines("g", 5))
	f.expect("filled again before the next reading", "g0", "g1", "g2", "g3", "g4")
}

func TestAnUnreadableLineIsCountedAndSkipped(t *testing.T) {
	m := newMachine(t)
	m.write("eve.json", "")
	f := m.follow("")
	f.titles()
	huge := `{"timestamp":"2026-12-28T08:00:00.000001+0000","x":"` + strings.Repeat("a", 3*maxLineBytes) + "\"}\n"
	m.write("eve.json", eveLine("a")+"not json\n\n"+huge+eveLine("b"))
	f.expect("around the damaged lines", "a", "b")
	if f.counts != (domain.IntakeCounts{Received: 2, Unreadable: 2}) {
		t.Errorf("counts = %+v", f.counts)
	}
	// Stopped in the middle of a line that is too long.
	m.write("eve.json", strings.TrimSuffix(huge, "\n"))
	f.expect("too long, not ended")
	f = f.restart()
	m.write("eve.json", "\n"+eveLine("c"))
	f.expect("after its end", "c")
	if len(f.input.buffer) != 0 {
		t.Errorf("%d bytes are kept in memory", len(f.input.buffer))
	}
}

func TestALargeFileIsReadInBoundedSteps(t *testing.T) {
	m := newMachine(t)
	m.write("eve.json", "")
	f := m.follow("")
	f.titles()
	m.write("eve.json", eveLines("a", 2*maxIntakeEvents+10))
	intake, err := f.input.Next(context.Background())
	if err != nil || len(intake.Events) != maxIntakeEvents || intake.UpToDate || intake.Position == "" {
		t.Fatalf("first step = (%d events, %v, %q, %v)", len(intake.Events), intake.UpToDate, intake.Position, err)
	}
	// Stopped there: the next events follow, none is read twice.
	f.position = intake.Position
	rest := f.restart().titles()
	if len(rest) != maxIntakeEvents+10 || rest[0] != fmt.Sprintf("a%d", maxIntakeEvents) {
		t.Fatalf("the rest = %d events from %q", len(rest), rest[0])
	}
}

func TestAFileThatCannotBeRead(t *testing.T) {
	m := newMachine(t)
	f := m.follow("")
	if got := f.code(); got != domain.SourceErrFileMissing {
		t.Errorf("absent = %s", got)
	}
	// Everything in a file that appears is new.
	m.write("eve.json", eveLine("a"))
	f.expect("created", "a")
	if os.Geteuid() != 0 {
		if err := os.Chmod(m.path("eve.json"), 0); err != nil {
			t.Fatal(err)
		}
		f = f.restart()
		if got := f.code(); got != domain.SourceErrFileDenied {
			t.Errorf("not readable = %s", got)
		}
		if err := os.Chmod(m.path("eve.json"), 0o600); err != nil {
			t.Fatal(err)
		}
		m.write("eve.json", eveLine("b"))
		f.expect("readable again", "b")
	}
	// Deleted: what was read is kept, then the file is missing.
	m.write("eve.json", eveLine("c"))
	if err := os.Remove(m.path("eve.json")); err != nil {
		t.Fatal(err)
	}
	intake, err := f.input.Next(context.Background())
	if err != nil || len(intake.Events) != 1 || intake.UpToDate {
		t.Fatalf("last events of a deleted file = (%+v, %v)", intake, err)
	}
	if got := f.code(); got != domain.SourceErrFileMissing {
		t.Errorf("deleted = %s", got)
	}
	// The whole directory made again.
	if err := os.RemoveAll(m.path("")); err != nil {
		t.Fatal(err)
	}
	if got := f.code(); got != domain.SourceErrFileMissing {
		t.Errorf("no directory = %s", got)
	}
	if err := os.MkdirAll(m.path(""), 0o750); err != nil {
		t.Fatal(err)
	}
	m.write("eve.json", eveLine("d"))
	f.expect("directory made again", "d")
}

func TestOnlyPlainFilesOfTheOpenedDirectoriesAreRead(t *testing.T) {
	m := newMachine(t)
	m.gateway.config.Directories = append(m.gateway.config.Directories, "/srv/eve/")
	for path, want := range map[string]bool{
		"/var/log/suricata/eve.json": true, "/var/log/suricata/a/eve.json": true, "/srv/eve/eve.json": true,
		"/var/log/suricata": false, "/var/log/suricata/": false, "/var/log/suricata/../shadow": false, "/var/log/suricata-other/eve.json": false,
		"/etc/shadow": false, "eve.json": false, "": false, "/srv/eve": false, "/srv/eve//a": false,
	} {
		if got := m.gateway.PathAllowed(path); got != want {
			t.Errorf("PathAllowed(%q) = %v, want %v", path, got, want)
		}
	}
	outside := filepath.Join(m.root, "secret.json")
	if err := os.WriteFile(outside, []byte(eveLine("secret")), 0o600); err != nil {
		t.Fatal(err)
	}
	links := map[string]string{"absolute": outside, "relative": "../../../secret.json", "inside": "real.json"}
	for name, target := range links {
		if err := os.Symlink(target, m.path(name)); err != nil {
			t.Fatal(err)
		}
	}
	m.write("real.json", eveLine("a"))
	if err := syscall.Mkfifo(m.path("pipe"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(m.path("directory"), 0o700); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]domain.SourceErrorCode{
		"absolute": domain.SourceErrFileRefused, "relative": domain.SourceErrFileRefused, "pipe": domain.SourceErrFileRefused,
		"directory": domain.SourceErrFileRefused, "inside": "",
	} {
		source := fileSource("/var/log/suricata/" + name)
		input, err := m.gateway.Open(source, "")
		if err != nil {
			t.Fatal(err)
		}
		_, err = input.Next(context.Background())
		input.Close()
		var got domain.SourceErrorCode
		if err != nil {
			got = fileError(err).Code
		}
		if got != want {
			t.Errorf("%s = %q, want %q", name, got, want)
		}
		if test := m.gateway.Test(context.Background(), source, ""); test.OK() != (want == "") {
			t.Errorf("test of %s = %+v", name, test.Steps)
		}
	}
	if _, err := m.gateway.Open(fileSource("/etc/shadow"), ""); fileError(err).Code != domain.SourceErrFileRefused {
		t.Errorf("a file of another directory = %v", err)
	}
	// On the machine itself, the directory may be a link of its administrator.
	if err := os.Symlink(m.path(""), filepath.Join(m.root, "link")); err != nil {
		t.Fatal(err)
	}
	native := New(Config{HostRoot: "/", Directories: []string{filepath.Join(m.root, "link")}})
	if test := native.Test(context.Background(), fileSource(filepath.Join(m.root, "link/real.json")), ""); !test.OK() || *test.Lines != 1 {
		t.Errorf("a linked directory = %+v", test)
	}
}

func TestTheTestOfAFile(t *testing.T) {
	m := newMachine(t)
	outcome := func() string {
		test := m.gateway.Test(context.Background(), fileSource("/var/log/suricata/eve.json"), "")
		var steps []string
		for _, step := range test.Steps {
			text := string(step.Name) + "=" + string(step.Status)
			if step.Error != nil {
				text += ":" + string(step.Error.Code)
			}
			steps = append(steps, text)
		}
		if test.Lines != nil {
			steps = append(steps, fmt.Sprint(*test.Lines))
		}
		return strings.Join(steps, " ")
	}
	check := func(name, want string) {
		t.Helper()
		if got := outcome(); got != want {
			t.Errorf("%s = %s, want %s", name, got, want)
		}
	}
	check("absent", "file=failed:file_missing permission=skipped format=skipped")
	m.write("eve.json", "")
	check("empty", "file=ok permission=ok format=ok 0")
	m.write("eve.json", "127.0.0.1 - - GET /\n")
	check("another log", "file=ok permission=ok format=failed:not_eve")
	m.write("eve.json", eveLines("a", 5000)+eveLine("cut")[:20])
	lines := testBytes / len(eveLine("a4999"))
	check("large", fmt.Sprintf("file=ok permission=ok format=ok %d", lines))
	if os.Geteuid() != 0 {
		if err := os.Chmod(m.path("eve.json"), 0); err != nil {
			t.Fatal(err)
		}
		check("not readable", "file=ok permission=failed:file_denied format=skipped")
	}
}
