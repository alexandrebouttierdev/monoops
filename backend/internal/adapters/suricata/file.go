package suricata

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"monoops/backend/internal/domain"
)

const (
	pollInterval = 2 * time.Second
	readBlock    = 256 << 10
	// maxLineBytes bounds one event; a longer line is skipped.
	maxLineBytes = 1 << 20
	// maxIntakeBytes bounds what one intake reads: a large file is caught up
	// with in many steps, the position being stored at each of them.
	maxIntakeBytes = 8 << 20
	// fingerprintBytes: the start of a file tells it from the one written
	// later in the same place.
	fingerprintBytes = 256
	// maxDirectoryEntries bounds the search of a renamed file.
	maxDirectoryEntries = 4096
)

// position is where the reading of a file stands: always at the start of a
// line, or inside one that is skipped.
type position struct {
	inode       uint64
	offset      int64
	fingerprint string
}

func (p position) String() string {
	return fmt.Sprintf("%d:%d:%s", p.inode, p.offset, p.fingerprint)
}

func parsePosition(value string) (position, bool) {
	parts := strings.Split(value, ":")
	if len(parts) != 3 {
		return position{}, false
	}
	inode, err := strconv.ParseUint(parts[0], 10, 64)
	if err != nil {
		return position{}, false
	}
	offset, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil || offset < 0 {
		return position{}, false
	}
	return position{inode: inode, offset: offset, fingerprint: parts[2]}, true
}

// fingerprint identifies the first bytes of a file already read: they never
// change while Suricata only adds lines.
func fingerprint(file *os.File, offset int64) (string, error) {
	start := make([]byte, min(offset, fingerprintBytes))
	if _, err := file.ReadAt(start, 0); err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	digest := sha256.Sum256(start)
	return hex.EncodeToString(digest[:8]), nil
}

// fileInput follows an EVE file through its rotations. root keeps every
// opening below the directory: a link that leaves it is refused. After an
// error both are closed, and the next reading opens them again.
type fileInput struct {
	gateway   *Gateway
	source    domain.SecuritySource
	directory string
	name      string

	// stored is where to go on from; known is false for a file never read,
	// which starts at its end.
	stored position
	known  bool

	root   *os.Root
	file   *os.File
	inode  uint64
	offset int64  // of the first byte of buffer
	buffer []byte // read and not used yet
	// skipping: the bytes up to the next line end belong to a line that is
	// too long, or that was begun before the source existed.
	skipping bool
}

func (g *Gateway) openFile(source domain.SecuritySource) (*fileInput, error) {
	directory, name, ok := g.locate(source.Settings.Path)
	if !ok {
		return nil, failure(domain.SourceErrFileRefused)
	}
	input := &fileInput{gateway: g, source: source, directory: directory, name: name}
	input.stored, input.known = parsePosition(source.Position)
	return input, nil
}

// openDirectory opens a directory of the machine. In a container it is
// looked for below the mounted machine: an absolute link would otherwise be
// followed inside the container.
func (g *Gateway) openDirectory(directory string) (*os.Root, error) {
	if g.config.HostRoot == "/" {
		return os.OpenRoot(directory)
	}
	host, err := os.OpenRoot(g.config.HostRoot)
	if err != nil {
		return nil, err
	}
	defer func() { _ = host.Close() }()
	return host.OpenRoot(strings.TrimPrefix(directory, "/"))
}

// fileError translates an error of the system.
func fileError(err error) *domain.SourceError {
	var refused *domain.SourceError
	switch {
	case errors.As(err, &refused):
		return refused
	case errors.Is(err, fs.ErrNotExist), errors.Is(err, syscall.ENOTDIR):
		return failure(domain.SourceErrFileMissing)
	case errors.Is(err, fs.ErrPermission):
		return failure(domain.SourceErrFileDenied)
	case strings.Contains(err.Error(), "escapes"), errors.Is(err, syscall.ELOOP):
		// os.Root has no exported error for a link that leaves it.
		return failure(domain.SourceErrFileRefused)
	}
	return failure(domain.SourceErrFileRead)
}

// openRegular opens a file for reading, without waiting on a pipe, and
// refuses what is not a plain file.
func openRegular(root *os.Root, name string) (*os.File, fs.FileInfo, error) {
	file, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, err
	}
	info, err := file.Stat()
	if err == nil && !info.Mode().IsRegular() {
		err = failure(domain.SourceErrFileRefused)
	}
	if err != nil {
		_ = file.Close()
		return nil, nil, err
	}
	return file, info, nil
}

func inodeOf(info fs.FileInfo) uint64 {
	if stat, ok := info.Sys().(*syscall.Stat_t); ok {
		return stat.Ino
	}
	return 0
}

// Close can be called more than once.
func (f *fileInput) Close() {
	f.closeFile()
	if f.root != nil {
		_ = f.root.Close()
		f.root = nil
	}
}

func (f *fileInput) closeFile() {
	if f.file != nil {
		_ = f.file.Close()
		f.file = nil
	}
	f.buffer, f.skipping = nil, false
}

// Next returns what was added to the file, at once when there is something,
// and after a wait otherwise.
func (f *fileInput) Next(ctx context.Context) (domain.SecurityIntake, error) {
	intake, err := f.read(ctx)
	if err == nil && intake.Position == "" {
		wait(ctx, f.gateway.poll)
		intake, err = f.read(ctx)
	}
	if ctx.Err() != nil {
		return domain.SecurityIntake{}, ctx.Err()
	}
	if err != nil {
		f.Close()
		return domain.SecurityIntake{}, fileError(err)
	}
	return intake, nil
}

func (f *fileInput) read(ctx context.Context) (domain.SecurityIntake, error) {
	var intake domain.SecurityIntake
	if err := f.prepare(); err != nil {
		return intake, err
	}
	before := f.stored
	for read := 0; ctx.Err() == nil && read < maxIntakeBytes; {
		f.takeLines(&intake)
		if len(intake.Events) >= maxIntakeEvents {
			break
		}
		count, err := f.fill()
		moved := count > 0
		if read += count; err == nil && !moved {
			moved, err = f.follow(&intake)
		}
		if err != nil && f.inode == before.inode && f.offset == before.offset {
			return intake, err
		}
		if err != nil {
			// What was read is delivered first; the error comes back with
			// the next reading.
			break
		}
		if !moved {
			intake.UpToDate = true
			break
		}
	}
	mark, err := fingerprint(f.file, f.offset)
	if err != nil {
		return intake, err
	}
	f.stored, f.known = position{inode: f.inode, offset: f.offset, fingerprint: mark}, true
	if f.stored != before || !intake.UpToDate {
		intake.Position = f.stored.String()
	}
	return intake, nil
}

// prepare opens what is not, and goes back to the start of a file emptied in
// place (copytruncate), even filled again since.
func (f *fileInput) prepare() error {
	if f.root == nil {
		root, err := f.gateway.openDirectory(f.directory)
		if err != nil {
			return f.missing(err)
		}
		f.root = root
	}
	if f.file == nil {
		return f.open()
	}
	info, err := f.file.Stat()
	if err != nil {
		return err
	}
	if !f.isStored(f.file, info) {
		f.offset, f.buffer, f.skipping = 0, nil, false
	}
	return nil
}

// missing notes that the file did not exist: what it holds later is all new.
func (f *fileInput) missing(err error) error {
	if errors.Is(err, fs.ErrNotExist) {
		f.known = true
	}
	return err
}

// open finds the file to go on with: the one read last, even under another
// name after a rotation, or else the current one.
func (f *fileInput) open() error {
	file, info, err := openRegular(f.root, f.name)
	if err != nil && (!f.known || !errors.Is(err, fs.ErrNotExist)) {
		return f.missing(err)
	}
	if !f.known {
		return f.start(file, info, info.Size())
	}
	if file != nil && f.isStored(file, info) {
		return f.start(file, info, f.stored.offset)
	}
	if renamed, renamedInfo := f.findStored(); renamed != nil {
		if file != nil {
			_ = file.Close()
		}
		return f.start(renamed, renamedInfo, f.stored.offset)
	}
	if file == nil {
		return err
	}
	return f.start(file, info, 0)
}

// start reads file from offset. In the middle of a line, its end is left
// out.
func (f *fileInput) start(file *os.File, info fs.FileInfo, offset int64) error {
	f.closeFile()
	f.file, f.inode, f.offset = file, inodeOf(info), offset
	if offset == 0 {
		return nil
	}
	last := make([]byte, 1)
	if _, err := file.ReadAt(last, offset-1); err != nil {
		return err
	}
	f.skipping = last[0] != '\n'
	return nil
}

// isStored reports whether file is the one f.stored speaks of, still holding
// what was read.
func (f *fileInput) isStored(file *os.File, info fs.FileInfo) bool {
	if inodeOf(info) != f.stored.inode || info.Size() < f.stored.offset {
		return false
	}
	mark, err := fingerprint(file, f.stored.offset)
	return err == nil && mark == f.stored.fingerprint
}

// findStored looks for a file renamed while MonoOps was stopped, in its
// directory. A compressed one is another file: its end is not read.
func (f *fileInput) findStored() (*os.File, fs.FileInfo) {
	parent := filepath.Dir(f.name)
	directory, err := f.root.Open(parent)
	if err != nil {
		return nil, nil
	}
	defer func() { _ = directory.Close() }()
	entries, err := directory.ReadDir(maxDirectoryEntries)
	if err != nil {
		return nil, nil
	}
	for _, entry := range entries {
		info, err := entry.Info()
		if err != nil || !info.Mode().IsRegular() || inodeOf(info) != f.stored.inode {
			continue
		}
		file, info, err := openRegular(f.root, filepath.Join(parent, entry.Name()))
		if err != nil {
			return nil, nil
		}
		if f.isStored(file, info) {
			return file, info
		}
		_ = file.Close()
	}
	return nil, nil
}

// fill adds a block to the buffer; it returns 0 at the end of the file.
func (f *fileInput) fill() (int, error) {
	info, err := f.file.Stat()
	if err != nil {
		return 0, err
	}
	end := len(f.buffer)
	if info.Size() <= f.offset+int64(end) {
		return 0, nil
	}
	f.buffer = slices.Grow(f.buffer, readBlock)
	count, err := f.file.ReadAt(f.buffer[end:end+readBlock], f.offset+int64(end))
	f.buffer = f.buffer[:end+count]
	if err != nil && !errors.Is(err, io.EOF) {
		return 0, err
	}
	return count, nil
}

// takeLines reads the complete lines of the buffer.
func (f *fileInput) takeLines(intake *domain.SecurityIntake) {
	now := f.gateway.now().UTC()
	used := 0
	for len(intake.Events) < maxIntakeEvents {
		end := bytes.IndexByte(f.buffer[used:], '\n')
		if end < 0 {
			break
		}
		line := f.buffer[used : used+end]
		used += end + 1
		if f.skipping {
			f.skipping = false
			continue
		}
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		read, ok := parseEvent(line, f.source, now)
		addReading(intake, read, ok)
	}
	f.offset += int64(used)
	f.buffer = f.buffer[used:]
	if len(intake.Events) < maxIntakeEvents && len(f.buffer) > maxLineBytes {
		// The line that does not end is counted once, then skipped.
		if !f.skipping {
			intake.Counts.Unreadable++
		}
		f.offset += int64(len(f.buffer))
		f.buffer, f.skipping = nil, true
	}
	if len(f.buffer) == 0 {
		f.buffer = nil
	}
}

func addReading(intake *domain.SecurityIntake, read reading, ok bool) {
	if !ok {
		intake.Counts.Unreadable++
		return
	}
	intake.Counts.Received++
	if read.Event != nil {
		intake.Events = append(intake.Events, *read.Event)
	}
	if read.Sensor != nil {
		intake.Sensor = read.Sensor
	}
}

// follow looks, at the end of the file, whether another one took its place;
// true when there is something else to read.
func (f *fileInput) follow(intake *domain.SecurityIntake) (bool, error) {
	current, err := f.root.Stat(f.name)
	if errors.Is(err, fs.ErrNotExist) {
		info, statErr := f.file.Stat()
		if statErr != nil {
			return false, statErr
		}
		if stat, ok := info.Sys().(*syscall.Stat_t); ok && stat.Nlink == 0 {
			return false, err // deleted
		}
		return false, nil // renamed, and not created again yet
	}
	if err != nil {
		return false, err
	}
	if inodeOf(current) == f.inode || current.Size() == 0 {
		// An empty new file: Suricata may still be writing to the former.
		return false, nil
	}
	// Suricata writes to the new file. What it added to the former one
	// before leaving it was maybe written since the last reading.
	if count, err := f.fill(); err != nil || count > 0 {
		return count > 0, err
	}
	file, info, err := openRegular(f.root, f.name)
	if err != nil {
		return false, err
	}
	if len(f.buffer) > 0 && !f.skipping {
		intake.Counts.Unreadable++ // a last line cut short
	}
	return true, f.start(file, info, 0)
}

// testBytes is what a test reads at the end of the file.
const testBytes = 256 << 10

func (g *Gateway) testFile(source domain.SecuritySource) domain.SourceTest {
	where := domain.SourceTestStep{Name: domain.SourceStepFile, Status: domain.SourceStepOK}
	permission := domain.SourceTestStep{Name: domain.SourceStepPermission, Status: domain.SourceStepOK}
	format := domain.SourceTestStep{Name: domain.SourceStepFormat, Status: domain.SourceStepOK}
	var test domain.SourceTest
	input, err := g.openFile(source)
	if err == nil {
		defer input.Close()
		input.root, err = g.openDirectory(input.directory)
	}
	if err == nil {
		var info fs.FileInfo
		if info, err = input.root.Stat(input.name); err == nil && !info.Mode().IsRegular() {
			err = failure(domain.SourceErrFileRefused)
		}
	}
	if err != nil {
		where.Error = fileError(err)
		test.Steps = domain.NewSteps(where, permission, format)
		return test
	}
	file, info, err := openRegular(input.root, input.name)
	if err != nil {
		permission.Error = fileError(err)
		test.Steps = domain.NewSteps(where, permission, format)
		return test
	}
	defer func() { _ = file.Close() }()
	lines, unreadable, err := countLastLines(file, info.Size(), source, g.now().UTC())
	switch {
	case err != nil:
		format.Error = fileError(err)
	case lines == 0 && unreadable > 0:
		format.Error = failure(domain.SourceErrNotEVE)
	default:
		test.Lines = &lines
	}
	test.Steps = domain.NewSteps(where, permission, format)
	return test
}

// countLastLines reads the last complete lines of a file.
func countLastLines(file *os.File, size int64, source domain.SecuritySource, now time.Time) (readable, unreadable int, err error) {
	from := max(size-testBytes, 0)
	data := make([]byte, size-from)
	count, err := file.ReadAt(data, from)
	if err != nil && !errors.Is(err, io.EOF) {
		return 0, 0, err
	}
	data = data[:count]
	if from > 0 {
		_, data, _ = bytes.Cut(data, []byte("\n"))
	}
	end := bytes.LastIndexByte(data, '\n')
	if end < 0 {
		return 0, 0, nil
	}
	for line := range bytes.SplitSeq(data[:end], []byte("\n")) {
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		if _, ok := parseEvent(line, source, now); ok {
			readable++
		} else {
			unreadable++
		}
	}
	return readable, unreadable, nil
}
