package updater

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
)

const (
	maxEntries        = 20000
	maxExtractedBytes = 1 << 30
)

// payloadFiles must be in the archive before anything is replaced.
var payloadFiles = []string{
	"install.sh", "bin/monoops", "bin/monoops-updater", "bin/monoops-backup-runner",
	"frontend/dist/index.html", "deployments/systemd/monoops.service",
}

// checkSum compares the file with its line in SHA256SUMS.
func checkSum(archive string, checksums []byte) error {
	name := filepath.Base(archive)
	var expected []byte
	for line := range strings.Lines(string(checksums)) {
		sum, file, found := strings.Cut(strings.TrimRight(line, "\r\n"), "  ")
		if !found || file != name {
			continue
		}
		decoded, err := hex.DecodeString(sum)
		if err != nil || len(decoded) != sha256.Size || expected != nil {
			return fmt.Errorf("invalid checksum line for %s", name)
		}
		expected = decoded
	}
	if expected == nil {
		return fmt.Errorf("no checksum for %s", name)
	}
	file, err := os.Open(archive)
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return fmt.Errorf("read %s: %w", name, err)
	}
	if subtle.ConstantTimeCompare(hash.Sum(nil), expected) != 1 {
		return fmt.Errorf("the checksum of %s does not match", name)
	}
	return nil
}

// extract unpacks the archive below destination and returns its single
// directory. Only directories and regular files are accepted, and os.Root
// keeps every write below destination.
func extract(archive, destination, directory string) (string, error) {
	file, err := os.Open(archive)
	if err != nil {
		return "", err
	}
	defer func() { _ = file.Close() }()
	compressed, err := gzip.NewReader(file)
	if err != nil {
		return "", err
	}
	root, err := os.OpenRoot(destination)
	if err != nil {
		return "", err
	}
	defer func() { _ = root.Close() }()
	reader := tar.NewReader(compressed)
	remaining := int64(maxExtractedBytes)
	for entries := 0; ; entries++ {
		header, err := reader.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return "", err
		}
		if entries >= maxEntries {
			return "", errors.New("too many entries")
		}
		name := strings.TrimSuffix(header.Name, "/")
		if path.Clean(name) != name || !filepath.IsLocal(name) || (name != directory && !strings.HasPrefix(name, directory+"/")) {
			return "", fmt.Errorf("unexpected path %q", header.Name)
		}
		switch header.Typeflag {
		case tar.TypeDir:
			if err := root.MkdirAll(name, 0o755); err != nil {
				return "", err
			}
		case tar.TypeReg:
			if header.Size > remaining {
				return "", errors.New("the extracted files are too large")
			}
			remaining -= header.Size
			if err := extractFile(root, name, header, reader); err != nil {
				return "", err
			}
		default:
			return "", fmt.Errorf("%q is neither a file nor a directory", header.Name)
		}
	}
	for _, name := range payloadFiles {
		info, err := root.Lstat(directory + "/" + name)
		if err != nil || !info.Mode().IsRegular() {
			return "", fmt.Errorf("%s is missing", name)
		}
	}
	return filepath.Join(destination, directory), nil
}

func extractFile(root *os.Root, name string, header *tar.Header, content io.Reader) error {
	if err := root.MkdirAll(path.Dir(name), 0o755); err != nil {
		return err
	}
	mode := os.FileMode(0o644)
	if header.Mode&0o100 != 0 {
		mode = 0o755
	}
	file, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	_, err = io.Copy(file, content)
	return errors.Join(err, file.Close())
}
