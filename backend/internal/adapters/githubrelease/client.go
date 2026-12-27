// Package githubrelease reads the stable releases of MonoOps published on
// GitHub. The repository is fixed: no address comes from the configuration,
// from a user or from an answer. The requests carry no version, no host name
// and no account.
package githubrelease

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"monoops/backend/internal/domain"
	"monoops/backend/internal/ports"
)

const (
	repository = "alexandrebouttierdev/monoops"
	apiBase    = "https://api.github.com"
	siteBase   = "https://github.com"
	userAgent  = "monoops"

	maxAnswerBytes = 1 << 20
	maxNotesBytes  = 20 << 10
	maxRedirects   = 5
	// headerTimeout bounds the wait for an answer; the context of the
	// caller bounds the whole transfer.
	headerTimeout = 10 * time.Second
)

// downloadHosts are where GitHub redirects the download of a release file.
var downloadHosts = []string{"github.com", "objects.githubusercontent.com", "release-assets.githubusercontent.com"}

var _ ports.ReleaseSource = (*Client)(nil)

type Client struct {
	client *http.Client
	api    string
	site   string
}

func New() *Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	transport.ResponseHeaderTimeout = headerTimeout
	transport.MaxIdleConns, transport.IdleConnTimeout = 2, 30*time.Second
	return newClient(transport, apiBase, siteBase, downloadHosts)
}

func newClient(transport http.RoundTripper, api, site string, hosts []string) *Client {
	return &Client{api: api, site: site, client: &http.Client{
		Transport: transport,
		CheckRedirect: func(request *http.Request, via []*http.Request) error {
			if len(via) >= maxRedirects {
				return errors.New("too many redirects")
			}
			if request.URL.Scheme != "https" || !slices.Contains(hosts, request.URL.Host) {
				return fmt.Errorf("redirect to %s refused", request.URL.Host)
			}
			return nil
		},
	}}
}

// CloseIdleConnections releases the connections kept for the next request.
func (c *Client) CloseIdleConnections() { c.client.CloseIdleConnections() }

type releaseAnswer struct {
	TagName     string    `json:"tag_name"`
	Draft       bool      `json:"draft"`
	Prerelease  bool      `json:"prerelease"`
	PublishedAt time.Time `json:"published_at"`
	Body        string    `json:"body"`
	Assets      []struct {
		Name  string `json:"name"`
		State string `json:"state"`
	} `json:"assets"`
}

// Latest returns the latest stable release.
func (c *Client) Latest(ctx context.Context) (domain.Release, error) {
	response, err := c.get(ctx, c.api+"/repos/"+repository+"/releases/latest", "application/vnd.github+json")
	if err != nil {
		return domain.Release{}, err
	}
	defer func() { _ = response.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(response.Body, maxAnswerBytes+1))
	if err != nil {
		return domain.Release{}, fmt.Errorf("%w: %v", domain.ErrReleaseUnreachable, err)
	}
	var answer releaseAnswer
	if len(data) > maxAnswerBytes || json.Unmarshal(data, &answer) != nil {
		return domain.Release{}, domain.ErrReleaseInvalid
	}
	text, tagged := strings.CutPrefix(answer.TagName, "v")
	version, err := domain.ParseVersion(text)
	if !tagged || err != nil || answer.Draft || answer.Prerelease {
		return domain.Release{}, domain.ErrReleaseInvalid
	}
	release := domain.Release{
		Version: version, PublishedAt: answer.PublishedAt.UTC(), Notes: cleanNotes(answer.Body),
		URL: siteBase + "/" + repository + "/releases/tag/v" + version.String(),
	}
	for _, asset := range answer.Assets {
		if asset.State == "uploaded" {
			release.Assets = append(release.Assets, asset.Name)
		}
	}
	return release, nil
}

// Download writes one file of a release, at most limit bytes.
func (c *Client) Download(ctx context.Context, version domain.Version, name string, limit int64, destination io.Writer) error {
	address := c.site + "/" + repository + "/releases/download/v" + version.String() + "/" + url.PathEscape(name)
	response, err := c.get(ctx, address, "application/octet-stream")
	if err != nil {
		return err
	}
	defer func() { _ = response.Body.Close() }()
	written, err := io.Copy(destination, io.LimitReader(response.Body, limit+1))
	if err != nil {
		return fmt.Errorf("%w: download %s: %v", domain.ErrReleaseUnreachable, name, err)
	}
	if written > limit {
		return fmt.Errorf("%w: %s exceeds %d bytes", domain.ErrReleaseInvalid, name, limit)
	}
	return nil
}

func (c *Client) get(ctx context.Context, address, accept string) (*http.Response, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, fmt.Errorf("prepare the request: %w", err)
	}
	request.Header.Set("Accept", accept)
	request.Header.Set("User-Agent", userAgent)
	response, err := c.client.Do(request)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", domain.ErrReleaseUnreachable, err)
	}
	switch response.StatusCode {
	case http.StatusOK:
		return response, nil
	case http.StatusForbidden, http.StatusTooManyRequests:
		err = domain.ErrReleaseRateLimited
	case http.StatusNotFound:
		err = fmt.Errorf("%w: not found", domain.ErrReleaseInvalid)
	default:
		err = fmt.Errorf("%w: HTTP status %d", domain.ErrReleaseUnreachable, response.StatusCode)
	}
	_ = response.Body.Close()
	return nil, err
}

// cleanNotes keeps the printable text of the notes, bounded.
func cleanNotes(text string) string {
	text = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' || (unicode.IsPrint(r) && r != utf8.RuneError) {
			return r
		}
		return -1
	}, text)
	if len(text) > maxNotesBytes {
		end := maxNotesBytes
		for !utf8.RuneStart(text[end]) {
			end--
		}
		text = text[:end]
	}
	return strings.TrimSpace(text)
}
