// Package suricata reads the events of Suricata: from an EVE JSON file of
// this machine, or sent by syslog. It never writes to Suricata nor to its
// files. A file is only read below the directories opened in manager.yaml,
// and a port is only opened when manager.yaml allows it.
package suricata

import (
	"context"
	"path"
	"slices"
	"strings"
	"sync"
	"time"

	"monoops/backend/internal/domain"
	"monoops/backend/internal/ports"

	"github.com/google/uuid"
)

// maxIntakeEvents bounds the events delivered, then written, at once.
const maxIntakeEvents = 500

var _ ports.SuricataGateway = (*Gateway)(nil)

// Config is what the administrator of the machine allows.
type Config struct {
	// HostRoot is the root of the supervised machine as MonoOps sees it.
	HostRoot string
	// Directories are the ones of the EVE files, as named on the machine.
	Directories []string
	// Syslog allows the sources to open a port.
	Syslog bool
}

// Gateway opens the inputs and knows which ports are open.
type Gateway struct {
	config Config
	now    func() time.Time
	// poll, receive and message are pollInterval, receiveWait and
	// messageTimeout; the tests shorten them.
	poll, receive, message time.Duration

	mu        sync.Mutex
	listening map[listenerKey]uuid.UUID
}

// New returns a gateway limited to config.
func New(config Config) *Gateway {
	return &Gateway{
		config: config, now: time.Now, poll: pollInterval, receive: receiveWait, message: messageTimeout,
		listening: map[listenerKey]uuid.UUID{},
	}
}

func (g *Gateway) Directories() []string { return slices.Clone(g.config.Directories) }
func (g *Gateway) SyslogEnabled() bool   { return g.config.Syslog }

func (g *Gateway) PathAllowed(file string) bool {
	_, _, ok := g.locate(file)
	return ok
}

// locate splits a file into the opened directory that holds it and its path
// below; false outside of all of them.
func (g *Gateway) locate(file string) (directory, name string, ok bool) {
	if !path.IsAbs(file) || path.Clean(file) != file {
		return "", "", false
	}
	for _, directory := range g.config.Directories {
		if name, found := strings.CutPrefix(file, strings.TrimSuffix(directory, "/")+"/"); found && name != "" {
			return directory, name, true
		}
	}
	return "", "", false
}

func (g *Gateway) Open(source domain.SecuritySource, secret string) (ports.SuricataInput, error) {
	if source.Settings.Access == domain.SuricataSyslog {
		return g.openSyslog(source, secret)
	}
	return g.openFile(source)
}

func (g *Gateway) Test(ctx context.Context, source domain.SecuritySource, secret string) domain.SourceTest {
	if source.Settings.Access == domain.SuricataSyslog {
		return g.testSyslog(ctx, source, secret)
	}
	return g.testFile(source)
}

func failure(code domain.SourceErrorCode) *domain.SourceError { return &domain.SourceError{Code: code} }

// wait returns after delay, or once ctx is cancelled.
func wait(ctx context.Context, delay time.Duration) {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
	case <-timer.C:
	}
}
