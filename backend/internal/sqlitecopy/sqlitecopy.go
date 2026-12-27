// Package sqlitecopy copies a SQLite database while applications use it.
package sqlitecopy

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"strings"
	"time"

	_ "modernc.org/sqlite" // Pure-Go SQLite driver registered as "sqlite".
)

const (
	// copyTimeout bounds the copy of one database.
	copyTimeout = 15 * time.Minute
	// copyBusyTimeout lets a copy wait for a writer holding a lock.
	copyBusyTimeout = 30 * time.Second
	copyMode        = 0o600
)

// sqliteHeader starts every SQLite database file.
var sqliteHeader = []byte("SQLite format 3\x00")

// CheckSource refuses anything but a regular SQLite file.
func CheckSource(database string) error {
	info, err := os.Lstat(database)
	if err != nil {
		return fmt.Errorf("cannot read the file: %w", err)
	}
	if !info.Mode().IsRegular() {
		return errors.New("not a regular file (a symbolic link is not followed)")
	}
	return checkHeader(database)
}

// Copy writes a consistent copy of the database into target, which must not
// exist, and checks it: VACUUM INTO reads one transaction of the database,
// whatever its journal mode, while the applications keep writing.
func Copy(ctx context.Context, database, target string) error {
	if err := CheckSource(database); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, copyTimeout)
	defer cancel()
	// Read-only: the copy never writes to the database itself.
	source := "file:" + (&url.URL{Path: database}).EscapedPath() + "?mode=ro" +
		fmt.Sprintf("&_pragma=busy_timeout(%d)", copyBusyTimeout.Milliseconds())
	db, err := sql.Open("sqlite", source)
	if err != nil {
		return fmt.Errorf("open: %w", err)
	}
	defer func() { _ = db.Close() }()
	if _, err := db.ExecContext(ctx, "VACUUM INTO ?", target); err != nil {
		_ = os.Remove(target)
		return fmt.Errorf("copy: %s", sqliteMessage(err))
	}
	if err := os.Chmod(target, copyMode); err != nil {
		return fmt.Errorf("protect the copy: %w", err)
	}
	return checkCopy(ctx, target)
}

func checkHeader(path string) error {
	file, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("cannot read the file: %w", err)
	}
	defer func() { _ = file.Close() }()
	header := make([]byte, len(sqliteHeader))
	if _, err := io.ReadFull(file, header); err != nil || !bytes.Equal(header, sqliteHeader) {
		return errors.New("not a SQLite database")
	}
	return nil
}

// checkCopy runs quick_check on the copy, which nothing else opens.
func checkCopy(ctx context.Context, path string) error {
	db, err := sql.Open("sqlite", "file:"+(&url.URL{Path: path}).EscapedPath()+"?mode=ro")
	if err != nil {
		return fmt.Errorf("open the copy: %w", err)
	}
	defer func() { _ = db.Close() }()
	var verdict string
	if err := db.QueryRowContext(ctx, "PRAGMA quick_check").Scan(&verdict); err != nil {
		return fmt.Errorf("check the copy: %s", sqliteMessage(err))
	}
	if verdict != "ok" {
		_ = os.Remove(path)
		return fmt.Errorf("the copy fails quick_check: %s", firstLine(verdict))
	}
	return nil
}

// sqliteMessage keeps the first line of a driver error, bounded.
func sqliteMessage(err error) string {
	return firstLine(err.Error())
}

func firstLine(text string) string {
	text, _, _ = strings.Cut(text, "\n")
	if len(text) > 300 {
		text = text[:300]
	}
	return text
}
