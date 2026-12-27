package githubrelease

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"monoops/backend/internal/domain"
)

const latestPath = "/repos/alexandrebouttierdev/monoops/releases/latest"

func serve(t *testing.T, handler http.HandlerFunc) *Client {
	t.Helper()
	server := httptest.NewTLSServer(handler)
	t.Cleanup(server.Close)
	host := strings.TrimPrefix(server.URL, "https://")
	return newClient(server.Client().Transport, server.URL, server.URL, []string{host})
}

func answer(tag, extra string) string {
	return fmt.Sprintf(`{"tag_name":%q,"published_at":"2026-12-27T10:00:00Z","html_url":"https://evil.example/",
		"body":"## Notes\u0000\u001b[31m\n- <b>fix</b>","assets":[
		{"name":"monoops_3.3.0_linux_amd64.tar.gz","state":"uploaded","browser_download_url":"https://evil.example/a"},
		{"name":"SHA256SUMS","state":"uploaded"},{"name":"SHA256SUMS.sig","state":"new"}]%s}`, tag, extra)
}

func TestLatest(t *testing.T) {
	client := serve(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != latestPath || r.Header.Get("User-Agent") != "monoops" || r.URL.RawQuery != "" {
			t.Errorf("unexpected request %s %q", r.URL, r.Header.Get("User-Agent"))
		}
		_, _ = w.Write([]byte(answer("v3.3.0", "")))
	})
	release, err := client.Latest(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if release.Version.String() != "3.3.0" || release.PublishedAt.IsZero() {
		t.Errorf("got %+v", release)
	}
	if release.URL != "https://github.com/alexandrebouttierdev/monoops/releases/tag/v3.3.0" {
		t.Errorf("the address must not come from the answer: %s", release.URL)
	}
	if release.Notes != "## Notes[31m\n- <b>fix</b>" {
		t.Errorf("control characters must be removed: %q", release.Notes)
	}
	// An asset still being uploaded is not published yet.
	if release.InstallableOn("amd64") {
		t.Errorf("assets = %v", release.Assets)
	}
}

func TestLatestRefusesInvalidAnswers(t *testing.T) {
	for name, body := range map[string]string{
		"pre-release":   answer("v3.3.0", `,"prerelease":true`),
		"draft":         answer("v3.3.0", `,"draft":true`),
		"no prefix":     answer("3.3.0", ""),
		"not a version": answer("v3.3.0-rc1", ""),
		"a path":        answer("v../../3.3.0", ""),
		"not JSON":      "<html>",
		"too large":     answer("v3.3.0", `,"x":"`+strings.Repeat("a", maxAnswerBytes)+`"`),
	} {
		t.Run(name, func(t *testing.T) {
			client := serve(t, func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(body)) })
			if release, err := client.Latest(context.Background()); !errors.Is(err, domain.ErrReleaseInvalid) {
				t.Errorf("got %+v, %v", release, err)
			}
		})
	}
}

func TestStatusCodes(t *testing.T) {
	for status, want := range map[int]error{
		http.StatusForbidden: domain.ErrReleaseRateLimited, http.StatusTooManyRequests: domain.ErrReleaseRateLimited,
		http.StatusNotFound: domain.ErrReleaseInvalid, http.StatusBadGateway: domain.ErrReleaseUnreachable,
	} {
		client := serve(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(status) })
		if _, err := client.Latest(context.Background()); !errors.Is(err, want) {
			t.Errorf("status %d: got %v, want %v", status, err, want)
		}
	}
	unreachable := newClient(http.DefaultTransport, "https://127.0.0.1:1", "https://127.0.0.1:1", nil)
	if _, err := unreachable.Latest(context.Background()); !errors.Is(err, domain.ErrReleaseUnreachable) {
		t.Errorf("without a server: %v", err)
	}
}

func TestDownload(t *testing.T) {
	version := domain.Version{Major: 3, Minor: 3}
	client := serve(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/alexandrebouttierdev/monoops/releases/download/v3.3.0/SHA256SUMS":
			http.Redirect(w, r, "/asset", http.StatusFound)
		case "/asset":
			_, _ = w.Write([]byte("0123456789"))
		case "/alexandrebouttierdev/monoops/releases/download/v3.3.0/elsewhere":
			http.Redirect(w, r, "https://evil.example/asset", http.StatusFound)
		case "/alexandrebouttierdev/monoops/releases/download/v3.3.0/plain":
			http.Redirect(w, r, "http://"+r.Host+"/asset", http.StatusFound)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
	var file bytes.Buffer
	if err := client.Download(context.Background(), version, "SHA256SUMS", 10, &file); err != nil || file.String() != "0123456789" {
		t.Errorf("got %q, %v", file.String(), err)
	}
	if err := client.Download(context.Background(), version, "SHA256SUMS", 9, &bytes.Buffer{}); !errors.Is(err, domain.ErrReleaseInvalid) {
		t.Errorf("a file above its limit must be refused: %v", err)
	}
	for _, name := range []string{"elsewhere", "plain", "../../../asset"} {
		file.Reset()
		if err := client.Download(context.Background(), version, name, 10, &file); err == nil || file.Len() != 0 {
			t.Errorf("%s: got %q, %v", name, file.String(), err)
		}
	}
}
