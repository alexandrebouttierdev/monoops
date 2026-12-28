package usecase

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"monoops/backend/internal/domain"
	"monoops/backend/internal/ports"

	"github.com/google/uuid"
	"go.uber.org/zap"
)

const (
	// sourceCycleTimeout bounds one collection, writes included.
	sourceCycleTimeout = 90 * time.Second
	// sourceTestTimeout is under the write timeout of the HTTP server.
	sourceTestTimeout = 12 * time.Second
	// sourceReconcile compares the collections with the stored sources, in
	// case a signal came while the database was busy.
	sourceReconcile = time.Minute
	// maxSourceBackoff bounds the wait of a source that keeps failing, unless
	// its own interval is longer.
	maxSourceBackoff      = 5 * time.Minute
	securityPurgeInterval = time.Hour
	securityPurgeTimeout  = time.Minute
	sourceRecordTimeout   = 5 * time.Second

	auditTargetSource            = "security_source"
	auditTargetSecurityRetention = "security_retention"
	// auditNewSource is the target of a test made before the creation.
	auditNewSource = "new"
)

// alertReadings are the numbers of alerts read, one after the other, until
// a known one is reached: most cycles stop at the first.
var alertReadings = []int{100, 1000, 5000}

// SecuritySourceInput is a source received from a client. A nil secret keeps
// the stored one. CertificateName asks for a new certificate and its key,
// made for the name or the address the senders of a TLS source use.
type SecuritySourceInput struct {
	Name     string
	Type     domain.SecuritySourceType
	Enabled  bool
	Settings domain.SecuritySourceSettings
	Secret   *string

	CertificateName string
}

// SecuritySourceUsecase manages the security sources and reads them
// (docs/SECURITY_MODULE.md). Run owns one goroutine per enabled source; it
// only reads the sources and never changes a decision there. Callers of the
// changes and of the tests must hold domain.PermManageSecurity: a source is
// an address the Manager connects to, a file it reads or a port it opens.
type SecuritySourceUsecase struct {
	repo     ports.SecuritySourceRepository
	store    ports.SecurityEventStore
	crowdsec ports.CrowdSecGateway
	suricata ports.SuricataGateway
	// box is nil without a secrets key: no source can then be added.
	box    ports.SecretBox
	audit  ports.AuditRecorder
	logger *zap.Logger
	now    func() time.Time

	// changes serialises the writes of the configuration.
	changes sync.Mutex
	// testing lets one test run at a time: it is a request to an address
	// typed by the user.
	testing sync.Mutex
	reload  chan struct{}
	purge   chan struct{}
}

func NewSecuritySourceUsecase(repo ports.SecuritySourceRepository, store ports.SecurityEventStore, crowdsec ports.CrowdSecGateway,
	suricata ports.SuricataGateway, box ports.SecretBox, audit ports.AuditRecorder, logger *zap.Logger) *SecuritySourceUsecase {
	return &SecuritySourceUsecase{
		repo: repo, store: store, crowdsec: crowdsec, suricata: suricata, box: box, audit: audit, logger: logger, now: time.Now,
		reload: make(chan struct{}, 1), purge: make(chan struct{}, 1),
	}
}

// SecretsAvailable reports whether the secrets key is loaded.
func (u *SecuritySourceUsecase) SecretsAvailable() bool { return u.box != nil }

// EVEDirectories lists the directories whose files a source may read, and
// SyslogEnabled reports whether a source may open a port: both are chosen in
// manager.yaml.
func (u *SecuritySourceUsecase) EVEDirectories() []string { return u.suricata.Directories() }
func (u *SecuritySourceUsecase) SyslogEnabled() bool      { return u.suricata.SyslogEnabled() }

func signal(channel chan struct{}) {
	select {
	case channel <- struct{}{}:
	default:
	}
}

func (u *SecuritySourceUsecase) Sources(ctx context.Context) ([]domain.SecuritySource, error) {
	return u.repo.SecuritySources(ctx)
}

// fromInput validates a source and its secret, nil when none was given. The
// certificate asked for is created here, with its key as the secret.
func (u *SecuritySourceUsecase) fromInput(input SecuritySourceInput) (domain.SecuritySource, *string, error) {
	source := domain.SecuritySource{Name: input.Name, Type: input.Type, Enabled: input.Enabled, Settings: input.Settings}
	secret := input.Secret
	if input.CertificateName != "" {
		if source.Settings.Protocol != domain.SyslogTLS || source.Settings.Certificate != "" || secret != nil || !domain.ValidCertificateName(input.CertificateName) {
			return source, nil, fmt.Errorf("%w: certificateName must be a host name or an IP address, for a TLS source without another certificate", domain.ErrInvalidSecuritySource)
		}
		certificate, key, err := u.suricata.NewCertificate(input.CertificateName)
		if err != nil {
			return source, nil, err
		}
		source.Settings.Certificate, secret = certificate, &key
	}
	source, err := source.Validate()
	if err != nil {
		return source, nil, err
	}
	if secret != nil {
		if err := source.ValidateSecret(*secret); err != nil {
			return source, nil, err
		}
	}
	return source, secret, nil
}

// checkAllowed refuses the file or the port that manager.yaml does not open.
// A source that is not enabled reads nothing and can still be changed.
func (u *SecuritySourceUsecase) checkAllowed(source domain.SecuritySource) error {
	switch {
	case !source.Enabled:
	case source.Settings.Access == domain.SuricataFile && !u.suricata.PathAllowed(source.Settings.Path):
		return fmt.Errorf("%w: path must be a file of a directory listed in security_eve_directories", domain.ErrInvalidSecuritySource)
	case source.Settings.Access == domain.SuricataSyslog && !u.suricata.SyslogEnabled():
		return domain.ErrSyslogDisabled
	}
	return nil
}

func (u *SecuritySourceUsecase) seal(source domain.SecuritySource, secret string) (string, error) {
	if u.box == nil {
		return "", domain.ErrSecretsUnavailable
	}
	return u.box.Seal([]byte(secret), domain.SecuritySourceAssociatedData(source.ID))
}

// unseal returns the secret of a source, empty for one that has none.
func (u *SecuritySourceUsecase) unseal(source domain.SecuritySource) (string, error) {
	if !source.NeedsSecret() {
		return "", nil
	}
	if u.box == nil {
		return "", domain.ErrSecretsUnavailable
	}
	secret, err := u.box.Open(source.SealedSecret, domain.SecuritySourceAssociatedData(source.ID))
	if err != nil {
		return "", fmt.Errorf("%w: %w", domain.ErrSecretsUnavailable, err)
	}
	return string(secret), nil
}

// CreateSource validates and stores a source with its secret sealed, then
// starts its collection.
func (u *SecuritySourceUsecase) CreateSource(ctx context.Context, actor domain.User, input SecuritySourceInput, requestID string) (domain.SecuritySource, error) {
	source, secret, err := u.fromInput(input)
	if err != nil {
		return domain.SecuritySource{}, err
	}
	if err := u.checkAllowed(source); err != nil {
		return domain.SecuritySource{}, err
	}
	now := u.now().UTC()
	source.ID, source.CreatedAt, source.UpdatedAt = uuid.New(), now, now
	switch {
	case secret != nil:
		if source.SealedSecret, err = u.seal(source, *secret); err != nil {
			return domain.SecuritySource{}, err
		}
	case source.NeedsSecret():
		return domain.SecuritySource{}, domain.ErrSourceSecretRequired
	}
	u.changes.Lock()
	defer u.changes.Unlock()
	if err := u.checkNotRead(ctx, source); err != nil {
		return domain.SecuritySource{}, err
	}
	if err := u.repo.CreateSecuritySource(ctx, source, sourceAuditEntry(actor, source.ID.String(), "create", requestID)); err != nil {
		return domain.SecuritySource{}, err
	}
	signal(u.reload)
	return source, nil
}

// checkNotRead refuses a second source on the same tool.
func (u *SecuritySourceUsecase) checkNotRead(ctx context.Context, source domain.SecuritySource) error {
	sources, err := u.repo.SecuritySources(ctx)
	if err != nil {
		return err
	}
	for _, other := range sources {
		if other.ID != source.ID && other.SameTool(source) {
			return domain.ErrSecuritySourceExists
		}
	}
	return nil
}

// UpdateSource replaces the configuration of a source. A new address, access
// or login needs the secret again: the stored one is never sent to a target
// it was not given for. A private key follows its certificate.
func (u *SecuritySourceUsecase) UpdateSource(ctx context.Context, actor domain.User, id uuid.UUID, input SecuritySourceInput, requestID string) (domain.SecuritySource, error) {
	source, secret, err := u.fromInput(input)
	if err != nil {
		return domain.SecuritySource{}, err
	}
	if err := u.checkAllowed(source); err != nil {
		return domain.SecuritySource{}, err
	}
	u.changes.Lock()
	defer u.changes.Unlock()
	current, err := u.repo.SecuritySource(ctx, id)
	if err != nil {
		return domain.SecuritySource{}, err
	}
	if source.Type != current.Type {
		return domain.SecuritySource{}, fmt.Errorf("%w: the type of a source cannot change", domain.ErrInvalidSecuritySource)
	}
	sameTarget, sameInput := current.SameTarget(source), current.SameInput(source)
	source.ID, source.CreatedAt, source.UpdatedAt = id, current.CreatedAt, u.now().UTC()
	if err := u.checkNotRead(ctx, source); err != nil {
		return domain.SecuritySource{}, err
	}
	switch {
	case secret != nil:
		if source.SealedSecret, err = u.seal(source, *secret); err != nil {
			return domain.SecuritySource{}, err
		}
	case !source.NeedsSecret():
	case !sameTarget:
		return domain.SecuritySource{}, domain.ErrSourceSecretRequired
	default:
		source.SealedSecret = current.SealedSecret
	}
	// The outcome of the former collections says nothing of a new target, a
	// new secret or a source enabled again.
	if sameInput {
		// What came before still came, and a file goes on from there.
		source.Position, source.LastReceivedAt = current.Position, current.LastReceivedAt
		if secret == nil && (current.Enabled || !source.Enabled) {
			source.SecuritySourceState = current.SecuritySourceState
		}
	}
	if err := u.repo.UpdateSecuritySource(ctx, source, sourceAuditEntry(actor, id.String(), "update", requestID)); err != nil {
		return domain.SecuritySource{}, err
	}
	if !sameTarget {
		if err := u.store.ForgetActiveDecisions(ctx, id); err != nil {
			return domain.SecuritySource{}, err
		}
	}
	signal(u.reload)
	return source, nil
}

// DeleteSource deletes a source with everything it reported.
func (u *SecuritySourceUsecase) DeleteSource(ctx context.Context, actor domain.User, id uuid.UUID, requestID string) error {
	u.changes.Lock()
	defer u.changes.Unlock()
	if err := u.repo.DeleteSecuritySource(ctx, id, sourceAuditEntry(actor, id.String(), "delete", requestID)); err != nil {
		return err
	}
	signal(u.reload)
	return nil
}

// TestSource checks a source without storing anything: the one of id when
// input is nil, the values typed otherwise. The stored secret of id is only
// used for the target it was given for. A failed check is an outcome, not an
// error.
func (u *SecuritySourceUsecase) TestSource(ctx context.Context, actor domain.User, id *uuid.UUID, input *SecuritySourceInput, requestID string) (domain.SourceTest, error) {
	source, secret, err := u.testedSource(ctx, id, input)
	if err != nil {
		return domain.SourceTest{}, err
	}
	if !u.testing.TryLock() {
		return domain.SourceTest{}, domain.ErrSourceTestRunning
	}
	defer u.testing.Unlock()
	testCtx, cancel := context.WithTimeout(ctx, sourceTestTimeout)
	defer cancel()
	var test domain.SourceTest
	if source.Type == domain.SecuritySourceSuricata {
		test = u.suricata.Test(testCtx, source, secret)
	} else {
		session, err := u.crowdsec.Open(source, secret)
		if err != nil {
			return domain.SourceTest{}, err
		}
		defer session.Close()
		test = session.Test(testCtx)
	}
	target := auditNewSource
	if id != nil {
		target = id.String()
	}
	entry := sourceAuditEntry(actor, target, "test", requestID)
	if !test.OK() {
		entry.Outcome = domain.AuditFailure
	}
	if err := u.audit.RecordAudit(ctx, entry); err != nil {
		return domain.SourceTest{}, err
	}
	return test, nil
}

func (u *SecuritySourceUsecase) testedSource(ctx context.Context, id *uuid.UUID, input *SecuritySourceInput) (domain.SecuritySource, string, error) {
	var source, current domain.SecuritySource
	var secret *string
	var err error
	if input != nil {
		if source, secret, err = u.fromInput(*input); err != nil {
			return source, "", err
		}
	}
	if id != nil {
		if current, err = u.repo.SecuritySource(ctx, *id); err != nil {
			return source, "", err
		}
		if input == nil {
			source = current
		}
		source.ID = current.ID
		if current.SameInput(source) {
			source.LastReceivedAt = current.LastReceivedAt
		}
	}
	switch {
	case secret != nil:
		return source, *secret, nil
	case !source.NeedsSecret():
		return source, "", nil
	case id == nil, !current.SameTarget(source):
		return source, "", domain.ErrSourceSecretRequired
	}
	stored, err := u.unseal(current)
	return source, stored, err
}

// RetentionDays is the retention of the events, in days.
func (u *SecuritySourceUsecase) RetentionDays(ctx context.Context) (int, error) {
	days, err := u.repo.SecurityRetentionDays(ctx)
	if err != nil {
		return 0, err
	}
	if days == nil {
		return domain.DefaultSecurityRetentionDays, nil
	}
	return *days, nil
}

// SetRetentionDays stores the retention and applies it soon after.
func (u *SecuritySourceUsecase) SetRetentionDays(ctx context.Context, actor domain.User, days int, requestID string) error {
	if err := domain.ValidateSecurityRetention(days); err != nil {
		return err
	}
	entry := domain.AuditEntry{
		Actor: actor.Username, TargetType: auditTargetSecurityRetention, TargetID: "events", Action: "update",
		RequestID: requestID, Outcome: domain.AuditSuccess,
	}
	if err := u.repo.SetSecurityRetentionDays(ctx, days, entry); err != nil {
		return err
	}
	signal(u.purge)
	return nil
}

func sourceAuditEntry(actor domain.User, target, action, requestID string) domain.AuditEntry {
	return domain.AuditEntry{
		Actor: actor.Username, TargetType: auditTargetSource, TargetID: target, Action: action,
		RequestID: requestID, Outcome: domain.AuditSuccess,
	}
}

// sourceWorker is the collection of one configuration of a source.
type sourceWorker struct {
	revision domain.SourceRevision
	cancel   context.CancelFunc
	done     chan struct{}
}

func (w sourceWorker) stop() {
	w.cancel()
	<-w.done
}

// Run keeps one collection per enabled source, restarted when its
// configuration changes, and purges the old events at start, then hourly,
// until ctx is cancelled. It returns once every collection has ended.
func (u *SecuritySourceUsecase) Run(ctx context.Context) {
	workers := map[uuid.UUID]sourceWorker{}
	defer func() {
		for _, worker := range workers {
			worker.stop()
		}
	}()
	reconcile, purge := time.NewTicker(sourceReconcile), time.NewTicker(securityPurgeInterval)
	defer reconcile.Stop()
	defer purge.Stop()
	u.purgeEvents(ctx)
	u.reconcile(ctx, workers)
	for {
		select {
		case <-ctx.Done():
			return
		case <-u.reload:
			u.reconcile(ctx, workers)
		case <-reconcile.C:
			u.reconcile(ctx, workers)
		case <-u.purge:
			u.purgeEvents(ctx)
		case <-purge.C:
			u.purgeEvents(ctx)
		}
	}
}

func (u *SecuritySourceUsecase) reconcile(ctx context.Context, workers map[uuid.UUID]sourceWorker) {
	readCtx, cancel := context.WithTimeout(ctx, sourceRecordTimeout)
	defer cancel()
	sources, err := u.repo.SecuritySources(readCtx)
	if err != nil {
		if ctx.Err() == nil {
			u.logger.Warn("could not read the security sources", zap.Error(err))
		}
		return
	}
	wanted := map[uuid.UUID]domain.SecuritySource{}
	for _, source := range sources {
		if source.Enabled {
			wanted[source.ID] = source
		}
	}
	for id, worker := range workers {
		if source, ok := wanted[id]; !ok || !source.UpdatedAt.Equal(worker.revision.UpdatedAt) {
			worker.stop()
			delete(workers, id)
		}
	}
	for id, source := range wanted {
		if _, ok := workers[id]; ok {
			continue
		}
		workerCtx, cancel := context.WithCancel(ctx)
		worker := sourceWorker{revision: source.Revision(), cancel: cancel, done: make(chan struct{})}
		workers[id] = worker
		go func() {
			defer close(worker.done)
			u.follow(workerCtx, source)
		}()
	}
}

// follow collects a source at its interval until ctx is cancelled.
func (u *SecuritySourceUsecase) follow(ctx context.Context, source domain.SecuritySource) {
	logger := u.logger.With(zap.String("source_id", source.ID.String()), zap.String("source_type", string(source.Type)))
	state := source.SecuritySourceState
	secret, err := u.unseal(source)
	if err != nil {
		// The key is read at start only: nothing to try again.
		logger.Warn("the secret of a security source cannot be opened", zap.Error(err))
		u.record(ctx, logger, source, state.Failed(&domain.SourceError{Code: domain.SourceErrSecrets}, u.now().UTC()))
		return
	}
	if source.Type == domain.SecuritySourceSuricata {
		u.followSuricata(ctx, logger, source, secret)
		return
	}
	session, err := u.crowdsec.Open(source, secret)
	if err != nil {
		logger.Warn("a security source cannot be used", zap.Error(err))
		u.record(ctx, logger, source, state.Failed(&domain.SourceError{Code: domain.SourceErrConnection}, u.now().UTC()))
		return
	}
	defer session.Close()
	collector := sourceCollector{usecase: u, source: source, session: session}
	failures := 0
	for {
		truncated, err := collector.collect(ctx)
		if ctx.Err() != nil || errors.Is(err, domain.ErrSecuritySourceNotFound) {
			return // stopped, changed or deleted: reconcile takes over
		}
		var failure *domain.SourceError
		switch {
		case err == nil:
			if state.FailingSince != nil {
				logger.Info("a security source answers again")
			}
			failures = 0
			state = state.Succeeded(truncated, u.now().UTC())
			u.record(ctx, logger, source, state)
		case errors.As(err, &failure):
			if state.FailingSince == nil || state.LastError != failure.Code {
				logger.Warn("a security source cannot be read", zap.String("code", string(failure.Code)), zap.Int("status", failure.Status))
			}
			failures++
			state = state.Failed(failure, u.now().UTC())
			u.record(ctx, logger, source, state)
		default:
			// The source answered, the database did not: it is not a failure
			// of the source.
			logger.Warn("could not store what a security source reported", zap.Error(err))
		}
		if !pause(ctx, sourceDelay(source.Interval(), failures)) {
			return
		}
	}
}

// pause waits for delay; false when ctx was cancelled first.
func pause(ctx context.Context, delay time.Duration) bool {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

// sourceDelay spaces the readings of a source that keeps failing.
func sourceDelay(interval time.Duration, failures int) time.Duration {
	limit := max(interval, maxSourceBackoff)
	delay := interval
	for range max(failures-1, 0) {
		if delay *= 2; delay >= limit {
			return limit
		}
	}
	return delay
}

func (u *SecuritySourceUsecase) record(ctx context.Context, logger *zap.Logger, source domain.SecuritySource, state domain.SecuritySourceState) {
	recordCtx, cancel := context.WithTimeout(ctx, sourceRecordTimeout)
	defer cancel()
	if err := u.repo.RecordSourceState(recordCtx, source.Revision(), state); err != nil && ctx.Err() == nil {
		logger.Warn("could not record the state of a security source", zap.Error(err))
	}
}

// sourceCollector reads one source. known holds the keys of the last
// reading, so that an unchanged list is not written again.
type sourceCollector struct {
	usecase *SecuritySourceUsecase
	source  domain.SecuritySource
	session ports.CrowdSecSession
	known   map[string]struct{}
}

func (c *sourceCollector) collect(ctx context.Context) (truncated bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, sourceCycleTimeout)
	defer cancel()
	if c.source.ReadsAlerts() {
		if err := c.collectAlerts(ctx); err != nil {
			return false, err
		}
	}
	decisions, truncated, err := c.session.ActiveDecisions(ctx)
	if err != nil {
		return false, err
	}
	return truncated, c.usecase.store.SyncDecisions(ctx, c.source.Revision(), decisions, !truncated, c.usecase.now().UTC())
}

// collectAlerts reads the alerts created last, and more of them until one
// is already stored: after a stop, or for the first reading, they may be
// many. They are written together, at the end: a reading that fails halfway
// leaves no hole that the next one would take for the end of the new alerts.
func (c *sourceCollector) collectAlerts(ctx context.Context) error {
	days, err := c.usecase.RetentionDays(ctx)
	if err != nil {
		return err
	}
	oldest := c.usecase.now().UTC().AddDate(0, 0, -days)
	var events []domain.SecurityEvent
	for _, limit := range alertReadings {
		if events, err = c.session.Alerts(ctx, limit); err != nil {
			return err
		}
		if len(events) < limit {
			break
		}
		last := events[len(events)-1]
		if _, known := c.known[last.Key]; known || last.OccurredAt.Before(oldest) {
			break
		}
		stored, err := c.usecase.store.HasSecurityEvent(ctx, c.source.ID, last.Key)
		if err != nil {
			return err
		}
		if stored {
			break
		}
	}
	keys := make(map[string]struct{}, len(events))
	fresh := make([]domain.SecurityEvent, 0, len(events))
	for _, event := range events {
		keys[event.Key] = struct{}{}
		// An event past the retention would be purged, then read again.
		if _, known := c.known[event.Key]; !known && !event.OccurredAt.Before(oldest) {
			fresh = append(fresh, event)
		}
	}
	if _, err := c.usecase.store.AddSecurityEvents(ctx, c.source.Revision(), fresh); err != nil {
		return err
	}
	c.known = keys
	return nil
}

// purgeEvents removes what is past the retention, and the oldest events
// beyond domain.MaxSecurityEvents.
func (u *SecuritySourceUsecase) purgeEvents(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, securityPurgeTimeout)
	defer cancel()
	days, err := u.RetentionDays(ctx)
	if err != nil {
		u.logger.Warn("could not read the retention of the security events", zap.Error(err))
		return
	}
	before := u.now().UTC().AddDate(0, 0, -days)
	for {
		deleted, err := u.store.PurgeSecurityEvents(ctx, before, domain.MaxSecurityEvents, domain.MaxSecurityRecords, purgeBatchSize)
		if err != nil {
			if !errors.Is(err, context.Canceled) {
				u.logger.Warn("could not purge the security events", zap.Error(err))
			}
			return
		}
		if deleted == 0 {
			return
		}
	}
}
