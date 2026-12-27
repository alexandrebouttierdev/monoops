package backuprunner

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"monoops/backend/internal/domain"
	"monoops/backend/internal/sqlitecopy"
)

// dumpSQLite copies each database consistently into root, at its own path
// below it (decision D-3): VACUUM INTO reads one transaction of the
// database, whatever its journal mode, while the applications keep
// writing. Each copy is then checked. It returns whether any copy was made
// and a message per database that could not be copied; a failure does not
// stop the backup, which then ends with a warning.
func dumpSQLite(ctx context.Context, root string, databases []string) (bool, []string) {
	if err := clearDumps(root); err != nil {
		return false, []string{fmt.Sprintf("%s: %v", root, err)}
	}
	made := false
	var failures []string
	for _, database := range databases {
		if err := dumpOne(ctx, root, database); err != nil {
			failures = append(failures, fmt.Sprintf("%s: %v", database, err))
			continue
		}
		made = true
	}
	return made, failures
}

// clearDumps empties root, keeping the directory itself.
func clearDumps(root string) error {
	entries, err := os.ReadDir(root)
	if errors.Is(err, os.ErrNotExist) {
		return os.MkdirAll(root, 0o700)
	}
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if err := os.RemoveAll(filepath.Join(root, entry.Name())); err != nil {
			return err
		}
	}
	return nil
}

func dumpOne(ctx context.Context, root, database string) error {
	target := domain.BackupDumpPath(root, database)
	if err := sqlitecopy.CheckSource(database); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
		return fmt.Errorf("create the copy directory: %w", err)
	}
	return sqlitecopy.Copy(ctx, database, target)
}
