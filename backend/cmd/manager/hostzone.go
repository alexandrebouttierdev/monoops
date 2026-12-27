package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// zoneInfo is the directory of the time zones, below the root of a machine.
const zoneInfo = "/usr/share/zoneinfo/"

// hostLocation returns the time zone of the machine whose root is mounted at
// root. The container has its own, usually UTC: planned tasks and backups
// would run and show at the wrong hour.
func hostLocation(root string) (*time.Location, error) {
	const localtime = "/etc/localtime"
	name, path := "Local", filepath.Join(root, localtime)
	target, err := os.Readlink(path)
	switch {
	case err == nil:
		// The link is relative to the machine, not to this container.
		if !filepath.IsAbs(target) {
			target = filepath.Join(filepath.Dir(localtime), target)
		}
		path = filepath.Join(root, target)
		if zone, found := strings.CutPrefix(filepath.Clean(target), zoneInfo); found {
			name = zone
		}
	case errors.Is(err, fs.ErrNotExist):
		return time.UTC, nil // localtime(5)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read the time zone of the machine: %w", err)
	}
	location, err := time.LoadLocationFromTZData(name, data)
	if err != nil {
		return nil, fmt.Errorf("read the time zone of the machine: %w", err)
	}
	return location, nil
}
