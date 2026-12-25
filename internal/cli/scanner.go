package cli

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/adegoodyer/save-my-mornings/internal/collect"
	"github.com/adegoodyer/save-my-mornings/internal/registry"
)

const (
	scanFor     = 10 * time.Minute // the longest that one image may take
	maxScan     = 64 << 20         // the most that one image's list may be
	scannerPort = "127.0.0.1:8103"
)

type scanRequest struct{ Image, Platform string }

// scanner answers a collector in the same pod: it reads one image at a time from its registry. It's a
// program of its own because that can take hundreds of MB, while a collector should stay small.
type scanner struct {
	scan func(ctx context.Context, image, platform string) (collect.Image, error)
	one  sync.Mutex
}

func (s *scanner) handler() http.Handler {
	mux := http.NewServeMux()
	say := func(w http.ResponseWriter, code int, body any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(body)
	}
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { say(w, http.StatusOK, map[string]bool{"ok": true}) })
	mux.HandleFunc("POST /scan", func(w http.ResponseWriter, r *http.Request) {
		var in scanRequest
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&in); err != nil || in.Image == "" {
			say(w, http.StatusBadRequest, map[string]string{"error": "which image?"})
			return
		}
		s.one.Lock()
		defer s.one.Unlock()
		ctx, cancel := context.WithTimeout(r.Context(), scanFor)
		defer cancel()
		img, err := s.scan(ctx, in.Image, in.Platform)
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			err = fmt.Errorf("it took longer than %s", scanFor)
		}
		if err != nil {
			say(w, http.StatusUnprocessableEntity, map[string]string{"error": err.Error()})
			return
		}
		say(w, http.StatusOK, img)
	})
	return mux
}

// askScanner is the collector's side: it has the scanner at base read an image.
func askScanner(base string, client *http.Client) func(context.Context, string, string) (collect.Image, error) {
	return func(ctx context.Context, image, platform string) (collect.Image, error) {
		body, err := json.Marshal(scanRequest{image, platform})
		if err != nil {
			return collect.Image{}, err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimSuffix(base, "/")+"/scan", bytes.NewReader(body))
		if err != nil {
			return collect.Image{}, err
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if errors.Is(err, syscall.ECONNREFUSED) {
			return collect.Image{}, fmt.Errorf("%w at %s", collect.ErrScannerDown, base)
		} else if err != nil {
			return collect.Image{}, scannerStopped(err)
		}
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode != http.StatusOK {
			var e struct{ Error string }
			_ = json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&e)
			return collect.Image{}, errors.New(cmp.Or(e.Error, "the scanner answered "+resp.Status))
		}
		var img collect.Image
		if err := json.NewDecoder(io.LimitReader(resp.Body, maxScan)).Decode(&img); err != nil {
			return collect.Image{}, scannerStopped(err)
		}
		return img, nil
	}
}

// scannerStopped is for a scanner that went away in the middle, which running out of memory does.
func scannerStopped(err error) error {
	var timeout net.Error
	if errors.As(err, &timeout) && timeout.Timeout() {
		return fmt.Errorf("it took longer than %s", scanFor)
	}
	return errors.New("the scanner stopped while reading it. If that keeps happening, give the scanner more memory")
}

// loopback makes sure that an address can only be reached from the same machine or pod: whoever can
// reach the scanner can use its registry logins.
func loopback(hostport string) error {
	host, _, err := net.SplitHostPort(hostport)
	if err != nil {
		return fmt.Errorf("%q isn't an address with a port, such as %s", hostport, scannerPort)
	}
	if ip, err := netip.ParseAddr(host); host != "localhost" && (err != nil || !ip.IsLoopback()) {
		return fmt.Errorf("the scanner has no login of its own, so it only works on the pod's own address, such as %s, not %s", scannerPort, hostport)
	}
	return nil
}

func scannerURL(s string) error {
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "http" || u.Path != "" && u.Path != "/" {
		return fmt.Errorf("%q isn't a scanner's address, such as http://%s", s, scannerPort)
	}
	return loopback(u.Host)
}

func newScanner(app *App) *cobra.Command {
	var listen string
	cmd := &cobra.Command{
		Use:   "scanner",
		Short: "Read container images for a cluster's collector in the same pod",
		Long: `Read what's in container images for a collector that runs in the same Kubernetes pod with --cluster
and --scanner. It needs Syft and enough memory for the largest image, which can be 1 GB. As a
container of its own it can have that, while the collector stays small.

It fetches one image at a time from its registry. For private registries, give it Docker's config file
with a login in it and set DOCKER_CONFIG to the folder the file is in. For Amazon ECR, Google Artifact
Registry and Azure Container Registry it can use the identity that the cloud gives the pod instead.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := loopback(listen); err != nil {
				return err
			}
			l, err := (&net.ListenConfig{}).Listen(cmd.Context(), "tcp", listen)
			if err != nil {
				return err
			}
			s := &http.Server{Handler: (&scanner{scan: collect.Syft{Login: (&registry.Logins{}).For}.FromRegistry}).handler(), ReadHeaderTimeout: 10 * time.Second}
			stop := context.AfterFunc(cmd.Context(), func() { _ = s.Close() })
			defer stop()
			fmt.Fprintf(app.Err, "ready to scan images on %s\n", l.Addr())
			if err := s.Serve(l); !errors.Is(err, http.ErrServerClosed) {
				return err
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&listen, "listen", scannerPort, "the address to listen on, only ever this pod's own")
	return cmd
}
