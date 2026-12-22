package claude

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
)

// Downloads is where Anthropic publishes Claude Code, as its own installer reads it.
const Downloads = "https://downloads.claude.ai/claude-code-releases"

var release = regexp.MustCompile(`^\d+\.\d+\.\d+$`)
var checksum = regexp.MustCompile(`^[a-f0-9]{64}$`)

// Platform is the name of this machine's build in Anthropic's manifest.
func Platform() string {
	arch := map[string]string{"amd64": "x64", "arm64": "arm64"}[runtime.GOARCH]
	return runtime.GOOS + "-" + arch
}

// Install puts one release of Claude Code, as Anthropic publishes it, at dir/claude. It checks it
// against the checksum in that release's manifest, as Anthropic's installer does, and keeps a copy
// that's already there and matches. It never updates by itself: the release is the one given.
func Install(ctx context.Context, client *http.Client, base, version, platform, dir string) (string, error) {
	if !release.MatchString(version) {
		return "", fmt.Errorf("%q isn't a release of Claude Code, such as 2.1.355", version)
	}
	var manifest struct {
		Version   string
		Platforms map[string]struct {
			Checksum string
			Size     int64
		}
	}
	raw, err := fetch(ctx, client, base+"/"+version+"/manifest.json", 1<<20)
	if err != nil {
		return "", fmt.Errorf("the manifest of Claude Code %s: %w", version, err)
	}
	if err := json.Unmarshal(raw, &manifest); err != nil {
		return "", fmt.Errorf("the manifest of Claude Code %s: %w", version, err)
	}
	want, ok := manifest.Platforms[platform]
	if !ok || !checksum.MatchString(want.Checksum) || want.Size <= 0 || manifest.Version != version {
		return "", fmt.Errorf("the manifest of Claude Code %s has no build for %s", version, platform)
	}
	path := filepath.Join(dir, "claude")
	if sum, err := fileSum(path); err == nil && sum == want.Checksum {
		return path, nil
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/"+version+"/"+platform+"/claude", nil)
	if err != nil {
		return "", err
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("downloading Claude Code %s: %s", version, resp.Status)
	}
	tmp, err := os.CreateTemp(dir, ".claude-*")
	if err != nil {
		return "", err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(tmp, h), io.LimitReader(resp.Body, want.Size+1))
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return "", fmt.Errorf("downloading Claude Code %s: %w", version, err)
	}
	if got := hex.EncodeToString(h.Sum(nil)); n != want.Size || got != want.Checksum {
		return "", fmt.Errorf("the build of Claude Code %s for %s doesn't match its manifest: %d bytes with checksum %s", version, platform, n, got)
	}
	if err := os.Chmod(tmp.Name(), 0o755); err != nil {
		return "", err
	}
	return path, os.Rename(tmp.Name(), path)
}

func fetch(ctx context.Context, client *http.Client, url string, most int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, errors.New(resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, most+1))
	if int64(len(b)) > most {
		return nil, errors.New("it's too big")
	}
	return b, err
}

func fileSum(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
