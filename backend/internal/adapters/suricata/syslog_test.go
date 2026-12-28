package suricata

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"monoops/backend/internal/domain"

	"github.com/google/uuid"
)

const rfc3164, rfc5424 = "<128>Dec 28 08:00:00 suricata[1]: ", "<134>1 2026-12-28T08:00:00.000001+00:00 fw.example suricata 1 - [meta sequenceId=\"1\"] "

func readAll(t *testing.T, reader io.Reader) (messages []string, tooLong int, err error) {
	t.Helper()
	buffered := bufio.NewReaderSize(reader, maxMessageBytes)
	for {
		message, err := readMessage(buffered)
		switch {
		case errors.Is(err, errMessageTooLong):
			tooLong++
		case errors.Is(err, io.EOF):
			return messages, tooLong, nil
		case err != nil:
			return messages, tooLong, err
		default:
			messages = append(messages, string(trimmed(message)))
		}
	}
}

func TestTheMessagesOfAStreamAreSplit(t *testing.T) {
	long := strings.Repeat("a", maxMessageBytes+10)
	for name, test := range map[string]struct {
		stream  string
		want    []string
		tooLong int
		fails   bool
	}{
		"lines":              {"<1>a\n<1>b\r\n<1>c", []string{"<1>a", "<1>b", "<1>c"}, 0, false},
		"lengths":            {"4 <1>a5 <1>\nb4 <1>c", []string{"<1>a", "<1>\nb", "<1>c"}, 0, false},
		"one after another":  {"4 <1>a<1>b\n4 <1>c", []string{"<1>a", "<1>b", "<1>c"}, 0, false},
		"long line":          {"<1>" + long + "\n<1>b\n", []string{"<1>b"}, 1, false},
		"long, with length":  {strconv.Itoa(len(long)) + " " + long + "4 <1>b", []string{"<1>b"}, 1, false},
		"largest":            {strconv.Itoa(maxMessageBytes) + " " + long[:maxMessageBytes] + "4 <1>b", []string{long[:maxMessageBytes], "<1>b"}, 0, false},
		"cut short":          {"4 <1>a10 <1>b", []string{"<1>a"}, 0, true},
		"length too large":   {"999999999999 a", nil, 0, true},
		"length beyond skip": {"99999999 a", nil, 0, true},
		"not a length":       {"1x a", nil, 0, true},
	} {
		for kind, reader := range map[string]io.Reader{"whole": strings.NewReader(test.stream), "in pieces": iotest.HalfReader(strings.NewReader(test.stream))} {
			got, tooLong, err := readAll(t, reader)
			if !slices.Equal(got, test.want) || tooLong != test.tooLong || (err != nil) != test.fails {
				t.Errorf("%s, %s = (%d messages, %d too long, %v)", name, kind, len(got), tooLong, err)
			}
		}
	}
}

func TestTheEventIsFoundAfterAnyHeader(t *testing.T) {
	event := strings.TrimSpace(eveLine("a"))
	for _, header := range []string{"", rfc3164, rfc5424, "<13>1 - - - - - - \xef\xbb\xbf", "<13>host suricata: @cee: "} {
		if got := string(eventOf([]byte(header + event + "\n\x00"))); got != event {
			t.Errorf("after %q = %q", header, got)
		}
	}
	for _, message := range []string{"", "<13>nothing here", "{", "{}"} {
		if got := eventOf([]byte(message)); got != nil {
			t.Errorf("%q = %q", message, got)
		}
	}
}

func FuzzReadMessage(f *testing.F) {
	f.Add([]byte("<1>a\n4 <1>b<1>c"))
	f.Add([]byte("99999999 a"))
	f.Fuzz(func(t *testing.T, stream []byte) {
		reader := bufio.NewReaderSize(bytes.NewReader(stream), maxMessageBytes)
		for range len(stream) + 1 {
			message, err := readMessage(reader)
			if err != nil && !errors.Is(err, errMessageTooLong) {
				return
			}
			if len(message) > maxMessageBytes {
				t.Fatalf("a message of %d bytes", len(message))
			}
		}
		if _, err := readMessage(reader); err == nil {
			t.Fatal("the stream never ends")
		}
	})
}

// receiver is a syslog source open on a free port of this machine.
type receiver struct {
	t      *testing.T
	input  *syslogInput
	source domain.SecuritySource
	counts domain.IntakeCounts
	titles []string
}

func freePort(t *testing.T, protocol domain.SyslogProtocol) int {
	t.Helper()
	if protocol == domain.SyslogUDP {
		packets, err := net.ListenPacket("udp", ":0")
		if err != nil {
			t.Fatal(err)
		}
		defer packets.Close()
		return packets.LocalAddr().(*net.UDPAddr).Port
	}
	listener, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	return listener.Addr().(*net.TCPAddr).Port
}

func syslogGateway() *Gateway {
	gateway := New(Config{HostRoot: "/", Syslog: true})
	gateway.receive = 20 * time.Millisecond
	return gateway
}

func syslogSource(t *testing.T, protocol domain.SyslogProtocol, senders ...string) domain.SecuritySource {
	t.Helper()
	return domain.SecuritySource{ID: uuid.New(), Name: "Pare-feu", Type: domain.SecuritySourceSuricata, Enabled: true,
		Settings: domain.SecuritySourceSettings{Access: domain.SuricataSyslog, Protocol: protocol, Port: freePort(t, protocol), Senders: senders}}
}

func receive(t *testing.T, gateway *Gateway, source domain.SecuritySource, secret string) *receiver {
	t.Helper()
	input, err := gateway.openSyslog(source, secret)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(input.Close)
	if intake, err := input.Next(context.Background()); err != nil || !intake.UpToDate {
		t.Fatalf("opening = (%+v, %v)", intake, err)
	}
	return &receiver{t: t, input: input, source: source}
}

// until reads until done or a few seconds.
func (r *receiver) until(what string, done func() bool) {
	r.t.Helper()
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); {
		intake, err := r.input.Next(context.Background())
		if err != nil {
			r.t.Fatal(err)
		}
		r.counts = r.counts.Add(intake.Counts)
		for _, event := range intake.Events {
			r.titles = append(r.titles, event.Title)
		}
		if done() {
			return
		}
	}
	r.t.Fatalf("%s: never seen; counts %+v, titles %q", what, r.counts, r.titles)
}

func (r *receiver) address() string { return "127.0.0.1:" + strconv.Itoa(r.source.Settings.Port) }

func dial(t *testing.T, network, address string) net.Conn {
	t.Helper()
	connection, err := net.DialTimeout(network, address, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = connection.Close() })
	return connection
}

func send(t *testing.T, connection io.Writer, text string) {
	t.Helper()
	if _, err := io.WriteString(connection, text); err != nil {
		t.Fatal(err)
	}
}

// closedByPeer reports whether the other side closes the connection.
func closedByPeer(connection net.Conn) bool {
	_ = connection.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, err := connection.Read(make([]byte, 1))
	var timeout net.Error
	return err != nil && !(errors.As(err, &timeout) && timeout.Timeout())
}

func TestTheEventsOfSuricataAreReceivedOverTCP(t *testing.T) {
	r := receive(t, syslogGateway(), syslogSource(t, domain.SyslogTCP, "127.0.0.1"), "")
	data, err := os.ReadFile(filepath.Join("testdata", "syslog-7.0.17.txt"))
	if err != nil {
		t.Fatal(err)
	}
	connection := dial(t, "tcp", r.address())
	send(t, connection, string(data))
	r.until("the capture of Suricata 7", func() bool { return r.counts.Received == 2 })
	message := rfc5424 + strings.TrimSpace(eveLine("counted"))
	send(t, connection, fmt.Sprintf("%d %s", len(message), message)+"<13>not Suricata\n\n"+strings.Repeat("x", maxMessageBytes+1)+"\n"+rfc3164+eveLine("last"))
	r.until("the last message", func() bool { return slices.Contains(r.titles, "last") })
	if want := []string{"LAB haute", "counted", "last"}; !slices.Equal(r.titles, want) {
		t.Errorf("titles = %q, want %q", r.titles, want)
	}
	if r.counts != (domain.IntakeCounts{Received: 4, Unreadable: 2}) {
		t.Errorf("counts = %+v", r.counts)
	}
	// Closing ends the connections and frees the port.
	r.input.Close()
	if !closedByPeer(connection) {
		t.Error("the connection outlives its source")
	}
	r.input.Close()
	receive(t, syslogGateway(), r.source, "")
}

func TestTheEventsOfSuricataAreReceivedOverUDP(t *testing.T) {
	source := syslogSource(t, domain.SyslogUDP, "127.0.0.0/8")
	r := receive(t, syslogGateway(), source, "")
	connection := dial(t, "udp", r.address())
	send(t, connection, rfc3164+eveLine("a"))
	send(t, connection, rfc3164+eveLine("cut")[:60])
	r.until("both messages", func() bool { return r.counts == (domain.IntakeCounts{Received: 1, Unreadable: 1}) })
	if !slices.Equal(r.titles, []string{"a"}) {
		t.Errorf("titles = %q", r.titles)
	}
	r.input.Close()
	source.Settings.Senders = []string{"192.0.2.1"}
	r = receive(t, syslogGateway(), source, "")
	send(t, connection, rfc3164+eveLine("b"))
	r.until("the refusal", func() bool { return r.counts == (domain.IntakeCounts{Refused: 1}) })
}

func TestASenderThatIsNotAllowedIsRefused(t *testing.T) {
	gateway := syslogGateway()
	input, err := gateway.openSyslog(syslogSource(t, domain.SyslogTCP, "192.0.2.0/24", "2001:db8::1"), "")
	if err != nil {
		t.Fatal(err)
	}
	defer input.Close()
	if _, err := input.Next(context.Background()); err != nil {
		t.Fatal(err)
	}
	connection := dial(t, "tcp", "127.0.0.1:"+strconv.Itoa(input.source.Settings.Port))
	if !closedByPeer(connection) {
		t.Fatal("a sender that is not allowed stays connected")
	}
	intake, err := input.Next(context.Background())
	if err != nil || intake.Counts != (domain.IntakeCounts{Refused: 1}) || intake.RefusedFrom != "127.0.0.1" || len(intake.Events) != 0 {
		t.Fatalf("intake = (%+v, %v)", intake, err)
	}
}

func TestTheConnectionsAreLimited(t *testing.T) {
	r := receive(t, syslogGateway(), syslogSource(t, domain.SyslogTCP, "127.0.0.1"), "")
	connections := make([]net.Conn, maxConnections)
	for i := range connections {
		connections[i] = dial(t, "tcp", r.address())
		send(t, connections[i], eveLine("a"))
	}
	r.until("every connection", func() bool { return r.counts.Received == maxConnections })
	if !closedByPeer(dial(t, "tcp", r.address())) {
		t.Fatal("one more connection is accepted")
	}
	// One that leaves makes room.
	_ = connections[0].Close()
	r.until("room for another", func() bool {
		connection := dial(t, "tcp", r.address())
		_, _ = io.WriteString(connection, eveLine("b"))
		return slices.Contains(r.titles, "b")
	})
}

func TestAMessageBegunMustEnd(t *testing.T) {
	gateway := syslogGateway()
	gateway.message = 100 * time.Millisecond
	r := receive(t, gateway, syslogSource(t, domain.SyslogTCP, "127.0.0.1"), "")
	quiet, slow := dial(t, "tcp", r.address()), dial(t, "tcp", r.address())
	send(t, slow, "<13>begun")
	if !closedByPeer(slow) {
		t.Error("a message that never ends keeps its connection")
	}
	// A quiet connection lasts longer than a message may.
	time.Sleep(3 * gateway.message)
	send(t, quiet, eveLine("after a silence"))
	r.until("the quiet sender", func() bool { return slices.Contains(r.titles, "after a silence") })
}

func TestTooManyEventsAreCountedNotKept(t *testing.T) {
	r := receive(t, syslogGateway(), syslogSource(t, domain.SyslogTCP, "127.0.0.1"), "")
	const sent = maxQueuedEvents + 300
	connection := dial(t, "tcp", r.address())
	send(t, connection, eveLines("a", sent))
	_ = connection.Close()
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		r.input.mu.Lock()
		received := r.input.counts.Received
		r.input.mu.Unlock()
		if received == sent {
			break
		}
	}
	intake, err := r.input.Next(context.Background())
	if err != nil || len(intake.Events) != maxIntakeEvents || intake.UpToDate || intake.Counts != (domain.IntakeCounts{Received: sent, Dropped: 300}) {
		t.Fatalf("first intake = (%d events, %+v, %v)", len(intake.Events), intake.Counts, err)
	}
	r.titles = nil
	r.until("the events kept", func() bool { return len(r.titles) == maxQueuedEvents-maxIntakeEvents })
}

func TestTheEventsOfSuricataAreReceivedOverTLS(t *testing.T) {
	gateway := syslogGateway()
	source := syslogSource(t, domain.SyslogTLS, "127.0.0.1")
	certificate, key, err := gateway.NewCertificate("127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	source.Settings.Certificate = certificate
	if source, err = source.Validate(); err != nil || source.ValidateSecret(key) != nil {
		t.Fatalf("the certificate created is refused: %v", err)
	}
	r := receive(t, gateway, source, key)
	trusted := x509.NewCertPool()
	trusted.AppendCertsFromPEM([]byte(certificate))
	connect := func(config *tls.Config) (*tls.Conn, error) {
		return tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", r.address(), config)
	}
	connection, err := connect(&tls.Config{RootCAs: trusted})
	if err != nil {
		t.Fatalf("a sender that checks the certificate: %v", err)
	}
	defer connection.Close()
	send(t, connection, rfc5424+eveLine("a"))
	r.until("the event", func() bool { return slices.Contains(r.titles, "a") })
	if _, err := connect(&tls.Config{RootCAs: trusted, ServerName: "other.example"}); err == nil {
		t.Error("the certificate is valid for another name")
	}
	old := &tls.Config{RootCAs: trusted, MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS11}
	if _, err := connect(old); err == nil {
		t.Error("TLS 1.1 is accepted")
	}
	send(t, dial(t, "tcp", r.address()), eveLine("in clear"))
	r.until("the refusals", func() bool { return r.counts.Refused == 3 })
	if slices.Contains(r.titles, "in clear") {
		t.Error("an event in clear is accepted")
	}

	// With an authority, only its senders are accepted.
	r.input.Close()
	senderCertificate, senderKey, err := gateway.NewCertificate("sender.example")
	if err != nil {
		t.Fatal(err)
	}
	pair, err := tls.X509KeyPair([]byte(senderCertificate), []byte(senderKey))
	if err != nil {
		t.Fatal(err)
	}
	authority, authorityKey := clientAuthority(t)
	source.Settings.CACertificate = authority
	r = receive(t, gateway, source, key)
	for name, config := range map[string]*tls.Config{"none": {RootCAs: trusted}, "of another": {RootCAs: trusted, Certificates: []tls.Certificate{pair}}} {
		if connection, err := connect(config); err == nil {
			// TLS 1.3 tells the refusal with the first reading.
			if !closedByPeer(connection) {
				t.Errorf("a certificate %s is accepted", name)
			}
			_ = connection.Close()
		}
	}
	known, err := connect(&tls.Config{RootCAs: trusted, Certificates: []tls.Certificate{signedBy(t, authority, authorityKey)}})
	if err != nil {
		t.Fatal(err)
	}
	defer known.Close()
	send(t, known, eveLine("known"))
	r.until("the known sender", func() bool { return slices.Contains(r.titles, "known") })
	if r.counts.Refused != 2 {
		t.Errorf("counts = %+v", r.counts)
	}
}

func TestTheTestOfAPort(t *testing.T) {
	gateway := syslogGateway()
	source := syslogSource(t, domain.SyslogTCP, "127.0.0.1")
	outcome := func(gateway *Gateway, source domain.SecuritySource, secret string) string {
		var steps []string
		for _, step := range gateway.Test(context.Background(), source, secret).Steps {
			text := string(step.Name) + "=" + string(step.Status)
			if step.Error != nil {
				text += ":" + string(step.Error.Code)
			}
			steps = append(steps, text)
		}
		return strings.Join(steps, " ")
	}
	check := func(name, got, want string) {
		t.Helper()
		if got != want {
			t.Errorf("%s = %s, want %s", name, got, want)
		}
	}
	check("free port", outcome(gateway, source, ""), "port=ok message=waiting")
	r := receive(t, gateway, source, "")
	check("its own port", outcome(gateway, source, ""), "port=ok message=waiting")
	now := time.Now()
	source.LastReceivedAt = &now
	check("something came", outcome(gateway, source, ""), "port=ok message=ok")
	other := source
	other.ID = uuid.Nil
	check("the port of another source", outcome(gateway, other, ""), "port=failed:port_in_use message=skipped")
	check("the port of another program", outcome(syslogGateway(), source, ""), "port=failed:port_in_use message=skipped")
	r.input.Close()
	check("closed by the administrator", outcome(New(Config{HostRoot: "/"}), source, ""), "port=failed:syslog_disabled message=skipped")

	certificate, key, err := gateway.NewCertificate("monoops.example")
	if err != nil {
		t.Fatal(err)
	}
	source.Settings.Protocol, source.Settings.Certificate, source.LastReceivedAt = domain.SyslogTLS, certificate, nil
	check("TLS", outcome(gateway, source, key), "port=ok certificate=ok message=waiting")
	if expires := gateway.Test(context.Background(), source, key).CertificateExpiresAt; expires == nil || expires.Before(now.AddDate(9, 11, 0)) {
		t.Errorf("term = %v", expires)
	}
	gateway.now = func() time.Time { return now.AddDate(11, 0, 0) }
	check("expired", outcome(gateway, source, key), "port=ok certificate=failed:certificate_expired message=skipped")
	input, err := gateway.openSyslog(source, key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := input.Next(context.Background()); fileError(err).Code != domain.SourceErrCertificate {
		t.Errorf("an expired certificate is served: %v", err)
	}
	// The error of a wrong key never quotes it.
	if _, err := gateway.Open(source, "-----BEGIN PRIVATE KEY-----\nc2VjcmV0\n-----END PRIVATE KEY-----"); err == nil || strings.Contains(err.Error(), "secret") {
		t.Errorf("wrong key = %v", err)
	}
}

func TestAPortTakenByAnotherProgram(t *testing.T) {
	gateway := syslogGateway()
	source := syslogSource(t, domain.SyslogTCP, "127.0.0.1")
	taken, err := net.Listen("tcp", ":"+strconv.Itoa(source.Settings.Port))
	if err != nil {
		t.Fatal(err)
	}
	input, err := gateway.openSyslog(source, "")
	if err != nil {
		t.Fatal(err)
	}
	defer input.Close()
	var refused *domain.SourceError
	if _, err := input.Next(context.Background()); !errors.As(err, &refused) || refused.Code != domain.SourceErrPortInUse {
		t.Fatalf("a taken port = %v", err)
	}
	_ = taken.Close()
	if _, err := input.Next(context.Background()); err != nil {
		t.Fatalf("the port freed is not opened: %v", err)
	}
}

func TestTheCertificateCreatedSignsNothing(t *testing.T) {
	certificate, _, err := New(Config{}).NewCertificate("monoops.example")
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode([]byte(certificate))
	parsed, err := x509.ParseCertificate(block.Bytes)
	if err != nil || parsed.IsCA || parsed.KeyUsage != x509.KeyUsageDigitalSignature || !slices.Equal(parsed.DNSNames, []string{"monoops.example"}) || len(parsed.IPAddresses) != 0 {
		t.Fatalf("certificate = (%+v, %v)", parsed, err)
	}
}
