// Command release-sign handles the signature of the releases. It is run by
// the maintainer and by the release workflow, and never shipped:
//
//	release-sign generate <private key file>  creates a key pair, prints the public key
//	release-sign sign <SHA256SUMS>            writes <SHA256SUMS>.sig
//
// sign reads the private key from MONOOPS_RELEASE_SIGNING_KEY and fails
// unless monoops-updater trusts it: a release that no machine could install
// is never published.
package main

import (
	"errors"
	"fmt"
	"io"
	"os"

	"monoops/backend/internal/releasesign"
)

const (
	keyVariable = "MONOOPS_RELEASE_SIGNING_KEY"
	usage       = "usage: release-sign generate <private key file> | sign <SHA256SUMS>"
)

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Getenv(keyVariable)); err != nil {
		fmt.Fprintf(os.Stderr, "release-sign: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string, output io.Writer, private string) error {
	if len(args) != 2 {
		return errors.New(usage)
	}
	switch args[0] {
	case "generate":
		return generate(args[1], output)
	case "sign":
		return sign(args[1], private)
	}
	return errors.New(usage)
}

func generate(path string, output io.Writer) error {
	public, private, err := releasesign.GenerateKey()
	if err != nil {
		return err
	}
	// O_EXCL: an existing key is never overwritten.
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("create the private key file: %w", err)
	}
	_, writeErr := file.WriteString(private + "\n")
	if err := errors.Join(writeErr, file.Close()); err != nil {
		return fmt.Errorf("write the private key file: %w", err)
	}
	_, err = fmt.Fprintln(output, public)
	return err
}

func sign(path, private string) error {
	if private == "" {
		return fmt.Errorf("%s is empty: create the key with scripts/release/new-signing-key.sh", keyVariable)
	}
	trusted, err := releasesign.TrustedKeys()
	if err != nil {
		return err
	}
	checksums, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read the checksums: %w", err)
	}
	signature, _, err := releasesign.Sign(private, checksums)
	if err != nil {
		return err
	}
	if err := releasesign.Verify(trusted, checksums, signature); err != nil {
		return fmt.Errorf("%s does not match release_keys.pub: %w", keyVariable, err)
	}
	if err := os.WriteFile(path+".sig", signature, 0o644); err != nil {
		return fmt.Errorf("write the signature: %w", err)
	}
	return nil
}
