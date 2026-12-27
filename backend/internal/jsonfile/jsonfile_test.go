package jsonfile

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

type document struct {
	Name string `json:"name"`
}

func TestRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "document.json")
	if err := WriteAtomic(path, document{Name: "a"}, 0o640); err != nil {
		t.Fatal(err)
	}
	var got document
	if err := ReadStrict(path, 100, &got); err != nil || got.Name != "a" {
		t.Fatalf("got %+v, %v", got, err)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o640 {
		t.Errorf("mode = %v, %v", info.Mode(), err)
	}
	if entries, _ := os.ReadDir(filepath.Dir(path)); len(entries) != 1 {
		t.Errorf("a temporary file was left: %v", entries)
	}
}

func TestReadStrictRefuses(t *testing.T) {
	for name, content := range map[string]string{
		"unknown field": `{"name":"a","other":1}`,
		"trailing data": `{"name":"a"}{"name":"b"}`,
		"too large":     `{"name":"` + strings.Repeat("a", 200) + `"}`,
		"not JSON":      "name",
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "document.json")
			if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := ReadStrict(path, 100, &document{}); err == nil {
				t.Error("must be refused")
			}
		})
	}
}

// The writer of the file may be a less privileged account than its reader.
func TestReadStrictRefusesSpecialFiles(t *testing.T) {
	directory := t.TempDir()
	target, link, fifo := filepath.Join(directory, "target"), filepath.Join(directory, "link"), filepath.Join(directory, "fifo")
	if err := os.WriteFile(target, []byte(`{"name":"a"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{link, fifo, directory} {
		done := make(chan error, 1)
		go func() { done <- ReadStrict(path, 100, &document{}) }()
		select {
		case err := <-done:
			if err == nil {
				t.Errorf("%s must be refused", filepath.Base(path))
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%s blocks the reader", filepath.Base(path))
		}
	}
}
