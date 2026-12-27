package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
)

// checkHealth asks GET /health to the Manager of this machine, listening as
// configured. It is the health check of the container image, which has no
// HTTP client.
func checkHealth(ctx context.Context, config Config) error {
	host, port, err := net.SplitHostPort(config.HTTPAddress)
	if err != nil {
		return fmt.Errorf("read the listening address: %w", err)
	}
	if ip := net.ParseIP(host); host == "" || (ip != nil && ip.IsUnspecified()) {
		host = "localhost"
	}
	scheme := "http"
	transport := &http.Transport{DisableKeepAlives: true}
	if config.TLSCertFile != "" {
		scheme = "https"
		if transport.TLSClientConfig, err = ownCertificateOnly(config.TLSCertFile); err != nil {
			return err
		}
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, scheme+"://"+net.JoinHostPort(host, port)+"/health", nil)
	if err != nil {
		return fmt.Errorf("prepare the request: %w", err)
	}
	response, err := (&http.Client{Transport: transport}).Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("the Manager answered %s", response.Status)
	}
	return nil
}

// ownCertificateOnly accepts the certificate the Manager is configured with
// and no other: it is reached by the loopback, under a name the certificate
// does not carry, and its authority may be unknown to the image.
func ownCertificateOnly(path string) (*tls.Config, error) {
	content, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read the certificate: %w", err)
	}
	block, _ := pem.Decode(content)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New("the certificate file does not start with a certificate")
	}
	certificate, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse the certificate: %w", err)
	}
	name := ""
	switch {
	case len(certificate.DNSNames) > 0:
		// A wildcard covers any single label.
		name = strings.Replace(certificate.DNSNames[0], "*", "monoops", 1)
	case len(certificate.IPAddresses) > 0:
		name = certificate.IPAddresses[0].String()
	default:
		return nil, errors.New("the certificate names no host")
	}
	roots := x509.NewCertPool()
	roots.AddCert(certificate)
	return &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots, ServerName: name}, nil
}
