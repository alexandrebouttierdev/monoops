package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// healthServer answers status on /health; it uses TLS with certificate when
// one is given. It returns the port it listens on.
func healthServer(t *testing.T, status int, certificate *tls.Certificate) string {
	t.Helper()
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/health" {
			status = http.StatusNotFound
		}
		w.WriteHeader(status)
	}))
	// A refused handshake is expected below.
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	if certificate == nil {
		server.Start()
	} else {
		server.TLS = &tls.Config{Certificates: []tls.Certificate{*certificate}}
		server.StartTLS()
	}
	t.Cleanup(server.Close)
	_, port, err := net.SplitHostPort(server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	return port
}

// selfSigned returns a certificate for the names and the path of its PEM.
func selfSigned(t *testing.T, names []string, ips []net.IP) (*tls.Certificate, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "monoops"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		DNSNames: names, IPAddresses: ips,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "cert.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, path
}

func TestCheckHealth(t *testing.T) {
	healthy := healthServer(t, http.StatusOK, nil)
	for name, address := range map[string]string{
		"every address": ":" + healthy, "every IPv4 address": "0.0.0.0:" + healthy, "one address": "127.0.0.1:" + healthy,
	} {
		if err := checkHealth(context.Background(), Config{HTTPAddress: address}); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, address := range map[string]string{
		"unhealthy": ":" + healthServer(t, http.StatusInternalServerError, nil), "no port": "127.0.0.1",
	} {
		if err := checkHealth(context.Background(), Config{HTTPAddress: address}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestCheckHealthTrustsTheConfiguredCertificateOnly(t *testing.T) {
	for name, hosts := range map[string]struct {
		names []string
		ips   []net.IP
	}{
		"name": {names: []string{"monoops.example"}}, "wildcard": {names: []string{"*.example.com"}},
		"address": {ips: []net.IP{net.IPv4(192, 0, 2, 1)}},
	} {
		certificate, path := selfSigned(t, hosts.names, hosts.ips)
		address := ":" + healthServer(t, http.StatusOK, certificate)
		if err := checkHealth(context.Background(), Config{HTTPAddress: address, TLSCertFile: path}); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		_, other := selfSigned(t, hosts.names, hosts.ips)
		if err := checkHealth(context.Background(), Config{HTTPAddress: address, TLSCertFile: other}); err == nil {
			t.Errorf("%s: another certificate was accepted", name)
		}
	}
	_, nameless := selfSigned(t, nil, nil)
	if err := checkHealth(context.Background(), Config{HTTPAddress: ":1", TLSCertFile: nameless}); err == nil {
		t.Error("a certificate without a host was accepted")
	}
}

func TestRunCommandHealthcheck(t *testing.T) {
	for port, want := range map[string]int{healthServer(t, http.StatusOK, nil): 0, healthServer(t, http.StatusBadGateway, nil): 1} {
		var stdout, stderr bytes.Buffer
		status := runCommand([]string{"healthcheck"}, &stdout, &stderr, func() (Config, error) {
			return Config{HTTPAddress: ":" + port}, nil
		})
		if status != want || stdout.Len() != 0 || (stderr.Len() == 0) != (want == 0) {
			t.Errorf("status %d, want %d, stderr %q", status, want, stderr.String())
		}
	}
}
