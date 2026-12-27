// Command monoops-updater installs the release confirmed by an
// administrator. monoops-update.service runs it as root, without argument
// (SPEC_ADMINISTRATION.md § 8 quater).
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"runtime"
	"syscall"

	"monoops/backend/internal/adapters/githubrelease"
	"monoops/backend/internal/releasesign"
	"monoops/backend/internal/updatejob"
	"monoops/backend/internal/updater"
)

// version is set at build time by scripts/release/build.sh.
var version = "dev"

// stateDir holds the lock, the download and the previous version.
const stateDir = "/var/lib/monoops-update"

func main() {
	if len(os.Args) != 1 {
		fmt.Fprintf(os.Stderr, "monoops-updater %s\nusage: started by monoops-update.service, without argument\n", version)
		os.Exit(2)
	}
	// systemd stops the unit with SIGTERM: a started installation is then
	// rolled back.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	err := run(ctx)
	stop()
	if err != nil {
		fmt.Fprintf(os.Stderr, "update failed: %v\n", err)
		os.Exit(1)
	}
}

func run(ctx context.Context) error {
	// Without a key the updater refuses the release, and says so in the
	// progress file.
	keys, err := releasesign.TrustedKeys()
	if err != nil && !errors.Is(err, releasesign.ErrNoTrustedKey) {
		return err
	}
	settings, err := loadSettings("/etc/monoops")
	if err != nil {
		return err
	}
	health, err := updater.NewHealthClient(settings.httpAddress, settings.tlsCertFile)
	if err != nil {
		return err
	}
	releases := githubrelease.New()
	defer releases.CloseIdleConnections()
	return updater.New(updater.Config{
		Version: version, Arch: runtime.GOARCH, Root: "/", StateDir: stateDir, DatabasePath: settings.databasePath,
		RequestPath: updatejob.DefaultRequestPath, StatusPath: updatejob.DefaultStatusPath,
	}, releases, updater.ScriptInstaller{Output: os.Stderr}, updater.Systemctl{Output: os.Stderr}, health, keys,
		func(format string, args ...any) { fmt.Fprintf(os.Stderr, format+"\n", args...) }).Run(ctx)
}
