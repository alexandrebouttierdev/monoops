package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestHostLocation(t *testing.T) {
	data, err := os.ReadFile("/usr/share/zoneinfo/Asia/Tokyo")
	if err != nil {
		t.Skipf("no time zone files on this system: %v", err)
	}
	at := time.Date(2026, 12, 27, 0, 0, 0, 0, time.UTC)
	tests := map[string]struct {
		prepare func(t *testing.T, localtime string)
		name    string
		hour    int
	}{
		"absolute link": {func(t *testing.T, localtime string) { link(t, "/usr/share/zoneinfo/Asia/Tokyo", localtime) }, "Asia/Tokyo", 9},
		"relative link": {func(t *testing.T, localtime string) { link(t, "../usr/share/zoneinfo/Asia/Tokyo", localtime) }, "Asia/Tokyo", 9},
		"plain file": {func(t *testing.T, localtime string) {
			if err := os.WriteFile(localtime, data, 0o644); err != nil {
				t.Fatal(err)
			}
		}, "Local", 9},
		"absent": {func(*testing.T, string) {}, "UTC", 0},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			zone := filepath.Join(root, "usr/share/zoneinfo/Asia/Tokyo")
			for _, directory := range []string{filepath.Dir(zone), filepath.Join(root, "etc")} {
				if err := os.MkdirAll(directory, 0o755); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.WriteFile(zone, data, 0o644); err != nil {
				t.Fatal(err)
			}
			test.prepare(t, filepath.Join(root, "etc/localtime"))
			location, err := hostLocation(root)
			if err != nil {
				t.Fatal(err)
			}
			if location.String() != test.name || at.In(location).Hour() != test.hour {
				t.Errorf("location %s, hour %d; want %s, %d", location, at.In(location).Hour(), test.name, test.hour)
			}
		})
	}
	t.Run("broken link", func(t *testing.T) {
		root := t.TempDir()
		if err := os.Mkdir(filepath.Join(root, "etc"), 0o755); err != nil {
			t.Fatal(err)
		}
		link(t, "/usr/share/zoneinfo/Asia/Tokyo", filepath.Join(root, "etc/localtime"))
		if location, err := hostLocation(root); err == nil {
			t.Errorf("location %v from a broken link", location)
		}
	})
}

func link(t *testing.T, target, path string) {
	t.Helper()
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
}
