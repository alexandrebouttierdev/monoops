package updater

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"

	"monoops/backend/internal/domain"
	"monoops/backend/internal/sqlitecopy"
)

// managedFiles are the files install.sh replaces. The configuration, the
// secrets key and the accounts are never changed by an update.
var managedFiles = []string{
	"usr/local/bin/monoops*",
	"etc/systemd/system/monoops*.service",
	"etc/systemd/system/monoops*.socket",
	"etc/systemd/system/monoops-backup@restore-in-place.service.d/*.conf",
	"etc/polkit-1/rules.d/50-monoops-*.rules",
	"usr/lib/tmpfiles.d/monoops-*.conf",
}

const (
	interfaceDir = "opt/monoops/frontend/dist"
	// spareBytes is kept free besides the copy of the database: programs,
	// interface, and the migrations of the new version.
	spareBytes = 512 << 20
)

// snapshot is the previous version, kept in StateDir/previous until the next
// update.
type snapshot struct {
	directory string
	root      string
	files     []string // relative to root
	database  string
	owner     *syscall.Stat_t
	mode      os.FileMode
}

func (s *snapshot) saved(name string) string     { return filepath.Join(s.directory, "files", name) }
func (s *snapshot) databaseCopy() string         { return filepath.Join(s.directory, "monoops.db") }
func (s *snapshot) installed(name string) string { return filepath.Join(s.root, name) }

// saveCurrent copies the database and the installed files. Nothing has been
// replaced yet when it fails.
func (u *Updater) saveCurrent(ctx context.Context) (*snapshot, error) {
	s := &snapshot{directory: filepath.Join(u.config.StateDir, "previous"), root: u.config.Root, database: u.config.DatabasePath}
	info, err := os.Stat(s.database)
	if err != nil {
		return nil, fail(domain.UpdateFailureBackup, "read the database: %w", err)
	}
	owner, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return nil, fail(domain.UpdateFailureBackup, "read the owner of the database")
	}
	s.owner, s.mode = owner, info.Mode().Perm()
	if err := os.RemoveAll(s.directory); err != nil {
		return nil, fail(domain.UpdateFailureBackup, "remove the older copy: %w", err)
	}
	needed := uint64(info.Size()) + spareBytes
	if wal, err := os.Stat(s.database + "-wal"); err == nil {
		needed += uint64(wal.Size())
	}
	free, err := u.free(u.config.StateDir)
	if err != nil {
		return nil, fail(domain.UpdateFailureBackup, "read the free space: %w", err)
	}
	if free < needed {
		return nil, fail(domain.UpdateFailureDisk, "%d MiB free, %d MiB needed", free>>20, needed>>20)
	}
	if err := s.save(ctx); err != nil {
		_ = os.RemoveAll(s.directory)
		return nil, fail(domain.UpdateFailureBackup, "%w", err)
	}
	return s, nil
}

func (s *snapshot) save(ctx context.Context) error {
	if err := os.Mkdir(s.directory, 0o700); err != nil {
		return err
	}
	files, err := s.managed()
	if err != nil {
		return err
	}
	for _, name := range files {
		if err := copyFile(s.installed(name), s.saved(name)); err != nil {
			return fmt.Errorf("copy %s: %w", name, err)
		}
	}
	s.files = files
	if err := copyTree(s.installed(interfaceDir), s.saved(interfaceDir)); err != nil {
		return fmt.Errorf("copy the interface: %w", err)
	}
	// Last, so that it is as recent as possible.
	if err := sqlitecopy.Copy(ctx, s.database, s.databaseCopy()); err != nil {
		return fmt.Errorf("copy the database: %w", err)
	}
	return nil
}

// managed lists the regular files install.sh may have replaced, relative to
// the root.
func (s *snapshot) managed() ([]string, error) {
	var names []string
	for _, pattern := range managedFiles {
		matches, err := filepath.Glob(filepath.Join(s.root, pattern))
		if err != nil {
			return nil, err
		}
		for _, match := range matches {
			info, err := os.Lstat(match)
			if err != nil {
				return nil, err
			}
			if !info.Mode().IsRegular() {
				continue
			}
			name, err := filepath.Rel(s.root, match)
			if err != nil {
				return nil, err
			}
			names = append(names, name)
		}
	}
	return names, nil
}

// restore puts everything back while the service is stopped. It goes on
// after an error, to restore as much as possible.
func (s *snapshot) restore() error {
	var failures []error
	kept := map[string]bool{}
	for _, name := range s.files {
		kept[name] = true
		if err := copyFile(s.saved(name), s.installed(name)); err != nil {
			failures = append(failures, fmt.Errorf("restore %s: %w", name, err))
		}
	}
	// Files that only the new version has.
	current, err := s.managed()
	failures = append(failures, err)
	for _, name := range current {
		if !kept[name] {
			failures = append(failures, os.Remove(s.installed(name)))
		}
	}
	if err := s.restoreInterface(); err != nil {
		failures = append(failures, fmt.Errorf("restore the interface: %w", err))
	}
	if err := s.restoreDatabase(); err != nil {
		failures = append(failures, fmt.Errorf("restore the database: %w", err))
	}
	return errors.Join(failures...)
}

func (s *snapshot) restoreInterface() error {
	installed := s.installed(interfaceDir)
	fresh := installed + ".restore"
	if err := os.RemoveAll(fresh); err != nil {
		return err
	}
	if err := copyTree(s.saved(interfaceDir), fresh); err != nil {
		return err
	}
	if err := os.RemoveAll(installed); err != nil {
		return err
	}
	return os.Rename(fresh, installed)
}

// restoreDatabase brings back the database saved before the migrations of
// the new version, which cannot be undone.
func (s *snapshot) restoreDatabase() error {
	fresh := s.database + ".restore"
	if err := copyFile(s.databaseCopy(), fresh); err != nil {
		return err
	}
	if err := errors.Join(os.Chown(fresh, int(s.owner.Uid), int(s.owner.Gid)), os.Chmod(fresh, s.mode)); err != nil {
		return err
	}
	// The journal of the replaced database must not be applied to this one.
	for _, suffix := range []string{"-wal", "-shm"} {
		if err := os.Remove(s.database + suffix); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	return os.Rename(fresh, s.database)
}

// copyFile writes the copy next to its place, then renames it: a running
// program keeps its own file.
func copyFile(source, target string) error {
	input, err := os.Open(source)
	if err != nil {
		return err
	}
	defer func() { _ = input.Close() }()
	info, err := input.Stat()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		return err
	}
	output, err := os.CreateTemp(filepath.Dir(target), ".monoops-update-*")
	if err != nil {
		return err
	}
	_, err = io.Copy(output, input)
	err = errors.Join(err, output.Chmod(info.Mode().Perm()), output.Sync(), output.Close())
	if err == nil {
		err = os.Rename(output.Name(), target)
	}
	if err != nil {
		_ = os.Remove(output.Name())
	}
	return err
}

// copyTree copies directories and regular files.
func copyTree(source, target string) error {
	return filepath.WalkDir(source, func(name string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		relative, err := filepath.Rel(source, name)
		if err != nil {
			return err
		}
		switch {
		case entry.IsDir():
			return os.MkdirAll(filepath.Join(target, relative), 0o755)
		case entry.Type().IsRegular():
			return copyFile(name, filepath.Join(target, relative))
		}
		return nil
	})
}
