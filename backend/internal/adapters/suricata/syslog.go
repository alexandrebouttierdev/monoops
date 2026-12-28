package suricata

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"syscall"
	"time"

	"monoops/backend/internal/domain"

	"github.com/google/uuid"
)

const (
	maxConnections = 16
	// maxQueuedEvents wait to be written; the next ones are dropped and
	// counted, which slows neither the sender nor its other logs.
	maxQueuedEvents  = 2000
	handshakeTimeout = 10 * time.Second
	// messageTimeout bounds a message once begun. A quiet connection is not
	// closed: a sensor may have nothing to say for hours, and the sender
	// would lose its next message before noticing.
	messageTimeout = 30 * time.Second
	receiveWait    = 5 * time.Second
	acceptPause    = time.Second
	udpBuffer      = 1 << 20
)

// keepAlive finds the senders that left without closing.
var keepAlive = net.KeepAliveConfig{Enable: true, Idle: time.Minute, Interval: 15 * time.Second, Count: 4}

type listenerKey struct {
	udp  bool
	port int
}

func keyOf(source domain.SecuritySource) listenerKey {
	return listenerKey{udp: source.Settings.Protocol == domain.SyslogUDP, port: source.Settings.Port}
}

// syslogInput receives the events of one source on its port. The port is
// opened by the first Next; Close ends every goroutine and waits for them.
type syslogInput struct {
	gateway *Gateway
	source  domain.SecuritySource
	senders []netip.Prefix
	tls     *tls.Config

	closer io.Closer // the open port, nil otherwise
	stop   context.CancelFunc
	done   sync.WaitGroup
	broken chan struct{} // closed when the port no longer receives

	events chan domain.SecurityEvent
	// arrived wakes Next for what is not an event kept.
	arrived chan struct{}

	mu          sync.Mutex
	counts      domain.IntakeCounts
	refusedFrom string
	sensor      *domain.SuricataSensor
	connections map[net.Conn]struct{}
}

func (g *Gateway) openSyslog(source domain.SecuritySource, secret string) (*syslogInput, error) {
	if !g.config.Syslog {
		return nil, failure(domain.SourceErrSyslogDisabled)
	}
	input := &syslogInput{
		gateway: g, source: source, connections: map[net.Conn]struct{}{},
		events: make(chan domain.SecurityEvent, maxQueuedEvents), arrived: make(chan struct{}, 1),
	}
	for _, sender := range source.Settings.Senders {
		prefix, ok := domain.ParseSender(sender)
		if !ok {
			return nil, domain.ErrInvalidSecuritySource
		}
		input.senders = append(input.senders, prefix)
	}
	if source.Settings.Protocol != domain.SyslogTLS {
		return input, nil
	}
	certificate, err := tls.X509KeyPair([]byte(source.Settings.Certificate), []byte(secret))
	if err != nil {
		return nil, domain.ErrInvalidSecuritySource // the error could quote the key
	}
	input.tls = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{certificate}}
	if source.Settings.CACertificate != "" {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM([]byte(source.Settings.CACertificate)) {
			return nil, domain.ErrInvalidSecuritySource
		}
		input.tls.ClientCAs, input.tls.ClientAuth = pool, tls.RequireAndVerifyClientCert
	}
	return input, nil
}

// listen opens a port on every address of the machine: the senders are
// checked one by one.
func listen(key listenerKey) (net.Listener, net.PacketConn, error) {
	config, address := net.ListenConfig{KeepAliveConfig: keepAlive}, ":"+strconv.Itoa(key.port)
	var listener net.Listener
	var packets net.PacketConn
	var err error
	if key.udp {
		packets, err = config.ListenPacket(context.Background(), "udp", address)
	} else {
		listener, err = config.Listen(context.Background(), "tcp", address)
	}
	switch {
	case errors.Is(err, syscall.EADDRINUSE):
		return nil, nil, failure(domain.SourceErrPortInUse)
	case err != nil:
		return nil, nil, failure(domain.SourceErrPortRefused)
	}
	return listener, packets, nil
}

func (s *syslogInput) start() error {
	key := keyOf(s.source)
	listener, packets, err := listen(key)
	if err != nil {
		return err
	}
	ctx, stop := context.WithCancel(context.Background())
	s.stop, s.broken = stop, make(chan struct{})
	if packets != nil {
		if connection, ok := packets.(*net.UDPConn); ok {
			_ = connection.SetReadBuffer(udpBuffer) // best effort: the system has its own limit
		}
		s.closer = packets
		s.done.Go(func() { s.receive(ctx, packets) })
	} else {
		s.closer = listener
		s.done.Go(func() { s.accept(ctx, listener) })
	}
	s.gateway.mu.Lock()
	s.gateway.listening[key] = s.source.ID
	s.gateway.mu.Unlock()
	return nil
}

// Close can be called more than once; Next opens the port again.
func (s *syslogInput) Close() {
	if s.closer == nil {
		return
	}
	s.gateway.mu.Lock()
	delete(s.gateway.listening, keyOf(s.source))
	s.gateway.mu.Unlock()
	s.stop()
	_ = s.closer.Close()
	s.mu.Lock()
	for connection := range s.connections {
		_ = connection.Close()
	}
	s.mu.Unlock()
	s.done.Wait()
	s.closer = nil
}

// Next returns what was received, at once when there is something, and after
// a wait otherwise.
func (s *syslogInput) Next(ctx context.Context) (domain.SecurityIntake, error) {
	if expires := s.source.CertificateExpiresAt(); s.tls != nil && expires != nil && !s.gateway.now().Before(*expires) {
		s.Close()
		return domain.SecurityIntake{}, failure(domain.SourceErrCertificate)
	}
	if s.closer == nil {
		if err := s.start(); err != nil {
			return domain.SecurityIntake{}, err
		}
		// Told at once: the port is open, whether something comes or not.
		return domain.SecurityIntake{UpToDate: true}, nil
	}
	var intake domain.SecurityIntake
	timer := time.NewTimer(s.gateway.receive)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return intake, ctx.Err()
	case <-s.broken:
		s.Close()
		return intake, failure(domain.SourceErrPortRefused)
	case event := <-s.events:
		intake.Events = append(intake.Events, event)
	case <-s.arrived:
	case <-timer.C:
	}
	for waiting := true; waiting && len(intake.Events) < maxIntakeEvents; {
		select {
		case event := <-s.events:
			intake.Events = append(intake.Events, event)
		default:
			waiting = false
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	intake.Counts, intake.Sensor, intake.RefusedFrom = s.counts, s.sensor, s.refusedFrom
	s.counts, s.sensor, s.refusedFrom = domain.IntakeCounts{}, nil, ""
	intake.UpToDate = len(s.events) == 0
	return intake, nil
}

func (s *syslogInput) wake() {
	select {
	case s.arrived <- struct{}{}:
	default:
	}
}

// take reads one message.
func (s *syslogInput) take(message []byte) {
	read, ok := parseEvent(eventOf(message), s.source, s.gateway.now().UTC())
	s.mu.Lock()
	switch {
	case !ok:
		s.counts.Unreadable++
	default:
		s.counts.Received++
		if read.Sensor != nil {
			s.sensor = read.Sensor
		}
	}
	s.mu.Unlock()
	if read.Event != nil {
		select {
		case s.events <- *read.Event:
		default:
			s.mu.Lock()
			s.counts.Dropped++
			s.mu.Unlock()
		}
	}
	s.wake()
}

func (s *syslogInput) unreadable() {
	s.mu.Lock()
	s.counts.Unreadable++
	s.mu.Unlock()
	s.wake()
}

func (s *syslogInput) refuse(sender netip.Addr) {
	s.mu.Lock()
	s.counts.Refused++
	s.refusedFrom = sender.String()
	s.mu.Unlock()
	s.wake()
}

// allowed reports whether an address is one of the senders.
func (s *syslogInput) allowed(address net.Addr) (netip.Addr, bool) {
	from, err := netip.ParseAddrPort(address.String())
	if err != nil {
		return netip.Addr{}, false
	}
	sender := from.Addr().Unmap().WithZone("")
	for _, prefix := range s.senders {
		if prefix.Contains(sender) {
			return sender, true
		}
	}
	return sender, false
}

// receive reads the datagrams: one is one message.
func (s *syslogInput) receive(ctx context.Context, packets net.PacketConn) {
	defer close(s.broken)
	buffer := make([]byte, maxMessageBytes)
	for {
		count, address, err := packets.ReadFrom(buffer)
		if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil {
			wait(ctx, acceptPause)
			continue
		}
		if sender, ok := s.allowed(address); !ok {
			s.refuse(sender)
			continue
		}
		s.take(buffer[:count])
	}
}

func (s *syslogInput) accept(ctx context.Context, listener net.Listener) {
	defer close(s.broken)
	for {
		connection, err := listener.Accept()
		if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
			if err == nil {
				_ = connection.Close()
			}
			return
		}
		if err != nil {
			wait(ctx, acceptPause) // no file descriptor left, for instance
			continue
		}
		sender, ok := s.allowed(connection.RemoteAddr())
		if !ok || !s.admit(connection) {
			_ = connection.Close()
			s.refuse(sender)
			continue
		}
		if ctx.Err() != nil {
			_ = connection.Close() // Close did not see this one
		}
		s.done.Go(func() { s.serve(connection, sender) })
	}
}

// admit counts a connection in; false beyond maxConnections.
func (s *syslogInput) admit(connection net.Conn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.connections) >= maxConnections {
		return false
	}
	s.connections[connection] = struct{}{}
	return true
}

// serve reads the messages of a connection until it closes.
func (s *syslogInput) serve(raw net.Conn, sender netip.Addr) {
	defer func() {
		_ = raw.Close()
		s.mu.Lock()
		delete(s.connections, raw)
		s.mu.Unlock()
	}()
	connection := raw
	if s.tls != nil {
		secured := tls.Server(raw, s.tls)
		ctx, cancel := context.WithTimeout(context.Background(), handshakeTimeout)
		err := secured.HandshakeContext(ctx)
		cancel()
		if err != nil {
			s.refuse(sender)
			return
		}
		connection = secured
	}
	reader := bufio.NewReaderSize(connection, maxMessageBytes)
	for {
		if _, err := reader.Peek(1); err != nil {
			return
		}
		if connection.SetReadDeadline(time.Now().Add(s.gateway.message)) != nil {
			return
		}
		message, err := readMessage(reader)
		switch {
		case errors.Is(err, errMessageTooLong):
			s.unreadable()
		case errors.Is(err, io.EOF):
			return
		case err != nil:
			// A message cut short, or a stream that is not syslog.
			s.unreadable()
			return
		case len(trimmed(message)) > 0:
			s.take(message)
		}
		if connection.SetReadDeadline(time.Time{}) != nil {
			return
		}
	}
}

// testSyslog tries the port, unless this source already holds it, and tells
// whether something came.
func (g *Gateway) testSyslog(_ context.Context, source domain.SecuritySource, secret string) domain.SourceTest {
	port := domain.SourceTestStep{Name: domain.SourceStepPort, Status: domain.SourceStepOK}
	certificate := domain.SourceTestStep{Name: domain.SourceStepCertificate, Status: domain.SourceStepOK}
	message := domain.SourceTestStep{Name: domain.SourceStepMessage, Status: domain.SourceStepWaiting}
	test := domain.SourceTest{LastReceivedAt: source.LastReceivedAt}
	if _, err := g.openSyslog(source, secret); err != nil {
		var refused *domain.SourceError
		if errors.As(err, &refused) {
			port.Error = refused
		} else {
			certificate.Error = failure(domain.SourceErrSecrets)
		}
	} else {
		port.Error = g.tryPort(source)
	}
	if source.LastReceivedAt != nil {
		message.Status = domain.SourceStepOK
	}
	if source.Settings.Protocol != domain.SyslogTLS {
		test.Steps = domain.NewSteps(port, message)
		return test
	}
	test.CertificateExpiresAt = source.CertificateExpiresAt()
	if test.CertificateExpiresAt != nil && !g.now().Before(*test.CertificateExpiresAt) {
		certificate.Error = failure(domain.SourceErrCertificate)
	}
	test.Steps = domain.NewSteps(port, certificate, message)
	return test
}

func (g *Gateway) tryPort(source domain.SecuritySource) *domain.SourceError {
	key := keyOf(source)
	g.mu.Lock()
	owner, open := g.listening[key]
	g.mu.Unlock()
	if open {
		if owner == source.ID && source.ID != uuid.Nil {
			return nil
		}
		return failure(domain.SourceErrPortInUse)
	}
	listener, packets, err := listen(key)
	if err != nil {
		var refused *domain.SourceError
		if errors.As(err, &refused) {
			return refused
		}
		return failure(domain.SourceErrPortRefused)
	}
	if packets != nil {
		_ = packets.Close()
		return nil
	}
	_ = listener.Close()
	return nil
}
