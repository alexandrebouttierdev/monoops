package updater

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	managerUnit = "monoops.service"
	// systemctlTimeout covers TimeoutStopSec= of the Manager.
	systemctlTimeout = 2 * time.Minute
	// stopGrace is what a stopped installer has to end.
	stopGrace = 15 * time.Second
	// maxOutputTail is the end of the output kept to explain a failure.
	maxOutputTail = 2048
)

// environment is all that the programs started here receive: nothing of the
// configuration of the Manager, which may hold a password.
var environment = []string{"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C.UTF-8", "HOME=/root", "NO_COLOR=1"}

// ScriptInstaller runs the install.sh of an authenticated release: a first
// installation and an update share one procedure.
type ScriptInstaller struct{ Output io.Writer }

func (i ScriptInstaller) Install(ctx context.Context, payload string) error {
	command := exec.CommandContext(ctx, "/bin/bash", filepath.Join(payload, "install.sh"), "--payload", payload)
	// Its children stop with it.
	command.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	command.Cancel = func() error { return syscall.Kill(-command.Process.Pid, syscall.SIGTERM) }
	return run(command, i.Output)
}

// Systemctl drives monoops.service with fixed commands.
type Systemctl struct{ Output io.Writer }

func (s Systemctl) Stop(ctx context.Context) error { return s.call(ctx, "stop", managerUnit) }

func (s Systemctl) Start(ctx context.Context) error {
	if err := s.call(ctx, "daemon-reload"); err != nil {
		return err
	}
	// The failed starts of the new version would delay or refuse this one.
	// It fails when systemd has already forgotten them: nothing to report.
	_ = Systemctl{Output: io.Discard}.call(ctx, "reset-failed", managerUnit)
	return s.call(ctx, "start", managerUnit)
}

func (s Systemctl) State(ctx context.Context) (ServiceState, error) {
	ctx, cancel := context.WithTimeout(ctx, systemctlTimeout)
	defer cancel()
	command := exec.CommandContext(ctx, "systemctl", "show", managerUnit, "--property=ActiveState,NRestarts")
	command.Env = environment
	output, err := command.Output()
	if err != nil {
		return ServiceState{}, fmt.Errorf("systemctl show: %w", err)
	}
	return parseState(string(output))
}

func parseState(output string) (ServiceState, error) {
	var state ServiceState
	found := false
	for line := range strings.Lines(output) {
		name, value, _ := strings.Cut(strings.TrimSpace(line), "=")
		switch name {
		case "ActiveState":
			found, state.Failed = true, value == "failed"
		case "NRestarts":
			restarts, err := strconv.Atoi(value)
			if err != nil {
				return ServiceState{}, fmt.Errorf("systemctl show: NRestarts %q", value)
			}
			state.Restarts = restarts
		}
	}
	if !found {
		return ServiceState{}, errors.New("systemctl show: no state")
	}
	return state, nil
}

func (s Systemctl) call(ctx context.Context, arguments ...string) error {
	ctx, cancel := context.WithTimeout(ctx, systemctlTimeout)
	defer cancel()
	if err := run(exec.CommandContext(ctx, "systemctl", arguments...), s.Output); err != nil {
		return fmt.Errorf("systemctl %s: %w", arguments[0], err)
	}
	return nil
}

// run sends the output to the journal and adds its last line to the error.
func run(command *exec.Cmd, output io.Writer) error {
	tail := &tailWriter{}
	command.Env, command.Dir = environment, "/"
	command.Stdout = io.MultiWriter(output, tail)
	command.Stderr = command.Stdout
	command.WaitDelay = stopGrace
	if err := command.Run(); err != nil {
		if line := tail.explanation(); line != "" {
			return fmt.Errorf("%w: %s", err, line)
		}
		return err
	}
	return nil
}

// tailWriter keeps the last bytes written.
type tailWriter struct{ data []byte }

func (w *tailWriter) Write(data []byte) (int, error) {
	w.data = append(w.data, data...)
	if extra := len(w.data) - maxOutputTail; extra > 0 {
		w.data = bytes.Clone(w.data[extra:])
	}
	return len(data), nil
}

// explanation is the line where install.sh gives up, or else the last one.
func (w *tailWriter) explanation() string {
	lines := strings.Split(strings.TrimSpace(strings.ToValidUTF8(string(w.data), "")), "\n")
	for _, line := range lines {
		if _, reason, found := strings.Cut(line, "ERREUR : "); found {
			return reason
		}
	}
	return lines[len(lines)-1]
}
