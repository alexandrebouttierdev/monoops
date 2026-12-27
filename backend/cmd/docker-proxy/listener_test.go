package main

import (
	"net"
	"os"
	"path/filepath"
	"testing"
)

// socketPath returns a short path: a Unix socket path is limited to about
// 100 bytes.
func socketPath(t *testing.T) string {
	t.Helper()
	directory, err := os.MkdirTemp("", "proxy")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(directory) })
	return filepath.Join(directory, "docker.sock")
}

func TestListenOnASocket(t *testing.T) {
	path := socketPath(t)
	for _, round := range []string{"first start", "after a kill"} {
		listener, err := listen(path)
		if err != nil {
			t.Fatalf("%s: %v", round, err)
		}
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o660 {
			t.Errorf("%s: mode %v, want 0660", round, info.Mode().Perm())
		}
		conn, err := net.Dial("unix", path)
		if err != nil {
			t.Fatalf("%s: %v", round, err)
		}
		_ = conn.Close()
		// A killed proxy leaves its socket behind.
		listener.(*net.UnixListener).SetUnlinkOnClose(false)
		_ = listener.Close()
	}
}

func TestListenKeepsAnotherFile(t *testing.T) {
	path := socketPath(t)
	if err := os.WriteFile(path, []byte("data"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := listen(path); err == nil {
		t.Fatal("a regular file was replaced by the socket")
	}
	if content, err := os.ReadFile(path); err != nil || string(content) != "data" {
		t.Fatalf("file = %q, %v", content, err)
	}
}

func TestListenRefusals(t *testing.T) {
	t.Setenv("LISTEN_PID", "")
	t.Setenv("LISTEN_FDS", "")
	for name, path := range map[string]string{
		"no path and no systemd": "", "relative path": "docker.sock", "missing directory": "/does-not-exist/docker.sock",
	} {
		if listener, err := listen(path); err == nil {
			_ = listener.Close()
			t.Errorf("%s: accepted", name)
		}
	}
}
