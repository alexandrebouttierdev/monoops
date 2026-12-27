package updater

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"time"
)

const (
	probeTimeout    = 5 * time.Second
	maxHealthAnswer = 64 << 10
)

// HealthClient reads /api/v1/health of the local Manager.
type HealthClient struct {
	address string
	client  *http.Client
}

// NewHealthClient targets the address the Manager listens on. With TLS, the
// certificate usually names a domain rather than a local address: it must
// then be the very certificate of the configuration.
func NewHealthClient(listen, certificateFile string) (*HealthClient, error) {
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		return nil, fmt.Errorf("listening address %q: %w", listen, err)
	}
	if address, err := netip.ParseAddr(host); host == "" || (err == nil && address.IsUnspecified()) {
		host = "127.0.0.1"
		if address.Is6() {
			host = "::1"
		}
	}
	scheme := "http"
	transport := &http.Transport{DisableKeepAlives: true}
	if certificateFile != "" {
		certificate, err := readCertificate(certificateFile)
		if err != nil {
			return nil, err
		}
		scheme = "https"
		transport.TLSClientConfig = &tls.Config{
			MinVersion: tls.VersionTLS12,
			// The chain and the name are replaced by the stricter
			// comparison below, on every connection.
			InsecureSkipVerify: true,
			VerifyConnection: func(state tls.ConnectionState) error {
				if len(state.PeerCertificates) == 0 || !bytes.Equal(state.PeerCertificates[0].Raw, certificate.Raw) {
					return errors.New("the service does not present its configured certificate")
				}
				return nil
			},
		}
	}
	return &HealthClient{
		address: scheme + "://" + net.JoinHostPort(host, port) + "/api/v1/health",
		client:  &http.Client{Transport: transport, Timeout: probeTimeout},
	}, nil
}

func readCertificate(path string) (*x509.Certificate, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read the TLS certificate: %w", err)
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("the TLS certificate is not in PEM format")
	}
	certificate, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("read the TLS certificate: %w", err)
	}
	return certificate, nil
}

func (c *HealthClient) Probe(ctx context.Context) (Health, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, c.address, nil)
	if err != nil {
		return Health{}, err
	}
	response, err := c.client.Do(request)
	if err != nil {
		return Health{}, err
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return Health{}, fmt.Errorf("the health answers %d", response.StatusCode)
	}
	var answer struct {
		Version  string `json:"version"`
		Database string `json:"database"`
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, maxHealthAnswer)).Decode(&answer); err != nil {
		return Health{}, fmt.Errorf("read the health: %w", err)
	}
	return Health{Version: answer.Version, Database: answer.Database}, nil
}
