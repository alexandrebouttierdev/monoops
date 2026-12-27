package main

import (
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"strconv"
)

// listen returns the listener of the proxy: the socket at path, or the one
// systemd opened when path is empty (monoops-docker-proxy.socket). A
// container has no systemd, so its image sets the path.
func listen(path string) (net.Listener, error) {
	if path == "" {
		return systemdListener()
	}
	return socketListener(path)
}

// socketListener creates a Unix socket open to the owner and the group of
// this process only. A socket left by a proxy that was killed is replaced;
// any other file is kept and refused.
func socketListener(path string) (net.Listener, error) {
	if !filepath.IsAbs(path) {
		return nil, fmt.Errorf("the socket path %q must be absolute", path)
	}
	info, err := os.Lstat(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return nil, fmt.Errorf("read the socket path: %w", err)
	case info.Mode().Type() != fs.ModeSocket:
		return nil, fmt.Errorf("%s exists and is not a socket", path)
	default:
		if err := os.Remove(path); err != nil {
			return nil, fmt.Errorf("remove the previous socket: %w", err)
		}
	}
	listener, err := net.Listen("unix", path)
	if err != nil {
		return nil, fmt.Errorf("listen on the socket: %w", err)
	}
	if err := os.Chmod(path, 0o660); err != nil {
		return nil, errors.Join(fmt.Errorf("restrict the socket: %w", err), listener.Close())
	}
	return listener, nil
}

func systemdListener() (net.Listener, error) {
	listenPID := os.Getenv("LISTEN_PID")
	listenFds := os.Getenv("LISTEN_FDS")
	if listenPID == "" || listenFds == "" {
		return nil, fmt.Errorf("expected a systemd socket-activated listener")
	}
	pid, err := strconv.Atoi(listenPID)
	if err != nil || pid != os.Getpid() {
		return nil, fmt.Errorf("invalid systemd LISTEN_PID")
	}
	fds, err := strconv.Atoi(listenFds)
	if err != nil || fds != 1 {
		return nil, fmt.Errorf("expected exactly one systemd listener")
	}
	file := os.NewFile(3, "docker-proxy-listener")
	if file == nil {
		return nil, fmt.Errorf("systemd listener file descriptor is unavailable")
	}
	listener, err := net.FileListener(file)
	closeErr := file.Close()
	if err != nil {
		return nil, err
	}
	if closeErr != nil {
		_ = listener.Close()
		return nil, closeErr
	}
	return listener, nil
}
