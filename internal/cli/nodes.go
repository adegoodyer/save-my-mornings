package cli

import (
	"bytes"
	"cmp"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/spf13/cobra"

	"github.com/adegoodyer/save-my-mornings/internal/collect"
)

const (
	nodesPort  = ":8104"
	nodeToken  = "/var/run/secrets/smm/token"
	maxReading = 4 << 20 // unpacked. One is about 100 KB
	knownFor   = 10 * time.Minute
)

// nodeDesk is where the collectors on a cluster's nodes tell the cluster's collector what they read.
type nodeDesk struct {
	nodes *collect.Nodes
	whose func(ctx context.Context, token string) (node string, err error) // asks Kubernetes
	say   func(format string, a ...any)

	mu    sync.Mutex
	known map[[sha256.Size]byte]knownNode // by the token's hash, so that Kubernetes isn't asked each minute
}

type knownNode struct {
	name  string
	until time.Time
}

func (d *nodeDesk) node(r *http.Request) (string, error) {
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || token == "" {
		return "", collect.ErrNotANode
	}
	key := sha256.Sum256([]byte(token))
	now := time.Now()
	d.mu.Lock()
	k, ok := d.known[key]
	d.mu.Unlock()
	if ok && now.Before(k.until) {
		return k.name, nil
	}
	name, err := d.whose(r.Context(), token)
	if err != nil {
		return "", err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	maps.DeleteFunc(d.known, func(_ [sha256.Size]byte, k knownNode) bool { return !now.Before(k.until) })
	if d.known == nil {
		d.known = map[[sha256.Size]byte]knownNode{}
	}
	d.known[key] = knownNode{name, now.Add(knownFor)}
	return name, nil
}

func (d *nodeDesk) handler() http.Handler {
	mux := http.NewServeMux()
	say := func(w http.ResponseWriter, code int, body any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(body)
	}
	from := func(then func(w http.ResponseWriter, r *http.Request, node string)) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			node, err := d.node(r)
			switch {
			case errors.Is(err, collect.ErrNotANode):
				say(w, http.StatusUnauthorized, map[string]string{"error": err.Error()})
			case err != nil:
				d.say("couldn't ask Kubernetes whose token a node's collector sent: %v", err)
				say(w, http.StatusBadGateway, map[string]string{"error": "Kubernetes couldn't be asked whose token this is. The cluster collector's log says why"})
			default:
				then(w, r, node)
			}
		}
	}
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { say(w, http.StatusOK, map[string]bool{"ok": true}) })
	mux.HandleFunc("GET /node/v1/reading/{digest}", from(func(w http.ResponseWriter, r *http.Request, node string) {
		say(w, http.StatusOK, map[string]bool{"known": d.nodes.Has(node, r.PathValue("digest"))})
	}))
	mux.HandleFunc("PUT /node/v1/reading", from(func(w http.ResponseWriter, r *http.Request, node string) {
		var in collect.NodeReading
		z, err := gzip.NewReader(http.MaxBytesReader(w, r.Body, maxReading))
		if err == nil {
			err = json.NewDecoder(io.LimitReader(z, maxReading)).Decode(&in)
		}
		if err != nil || in.Kernel == "" {
			say(w, http.StatusBadRequest, map[string]string{"error": "that isn't a node's reading"})
			return
		}
		d.nodes.Put(node, in)
		say(w, http.StatusOK, map[string]bool{"known": true})
	}))
	return mux
}

func (d *nodeDesk) serve(ctx context.Context, listen string) error {
	l, err := (&net.ListenConfig{}).Listen(ctx, "tcp", listen)
	if err != nil {
		return err
	}
	s := &http.Server{Handler: d.handler(), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: time.Minute, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 32 << 10}
	context.AfterFunc(ctx, func() { _ = s.Close() })
	go func() {
		if err := s.Serve(l); !errors.Is(err, http.ErrServerClosed) {
			d.say("can't hear from the nodes' collectors any more: %v", err)
		}
	}()
	return nil
}

// reading is smm collector node: it reads the node it runs on and tells the cluster's collector.
type reading struct {
	to        string
	tokenFile string
	client    *http.Client
	read      func(context.Context) (collect.NodeReading, error)
	say       func(format string, a ...any)

	every, look time.Duration // tests make them short
}

func (n *reading) ask(ctx context.Context, method, path string, body []byte) (known bool, err error) {
	token, err := os.ReadFile(n.tokenFile) // each time, as Kubernetes replaces it
	if err != nil {
		return false, err
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimSuffix(n.to, "/")+path, bytes.NewReader(body))
	if err != nil {
		return false, err
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(token)))
	resp, err := n.client.Do(req)
	if err != nil {
		return false, err
	}
	defer func() { _ = resp.Body.Close() }()
	var out struct {
		Known bool
		Error string
	}
	err = json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&out)
	if resp.StatusCode != http.StatusOK {
		return false, errors.New(cmp.Or(out.Error, "the cluster's collector answered "+resp.Status))
	}
	return out.Known, err
}

func (n *reading) tell(ctx context.Context, r collect.NodeReading) error {
	known, err := n.ask(ctx, http.MethodGet, "/node/v1/reading/"+r.Digest(), nil)
	if err != nil || known {
		return err
	}
	var b bytes.Buffer
	z := gzip.NewWriter(&b)
	if err := json.NewEncoder(z).Encode(r); err != nil {
		return err
	}
	if err := z.Close(); err != nil {
		return err
	}
	if _, err := n.ask(ctx, http.MethodPut, "/node/v1/reading", b.Bytes()); err != nil {
		return err
	}
	n.say("told the cluster's collector about this node: %d modules are loaded", len(r.Loaded))
	return nil
}

// run asks every minute whether the cluster's collector still knows the reading, as it keeps them in
// memory and may have been restarted. The node itself is only read again every 15 minutes.
func (n *reading) run(ctx context.Context) error {
	every, look := cmpDur(n.every, time.Minute), cmpDur(n.look, 15*time.Minute)
	var r collect.NodeReading
	var at time.Time
	failed := ""
	for {
		var err error
		if at.IsZero() || time.Since(at) >= look {
			var now collect.NodeReading
			if now, err = n.read(ctx); err == nil {
				r, at = now, time.Now()
			}
		}
		if !at.IsZero() {
			err = errors.Join(err, n.tell(ctx, r))
		}
		if ctx.Err() != nil {
			return nil
		}
		pause := every
		if err != nil {
			pause = every / 6          // the collector often starts at the same time and only waits 90 seconds
			if err.Error() != failed { // once, not every time
				n.say("couldn't tell the cluster's collector, so trying again every %s: %v", pause, err)
			}
		}
		if failed = ""; err != nil {
			failed = err.Error()
		}
		sleep(ctx, pause)
		if ctx.Err() != nil {
			return nil
		}
	}
}

func newNode(app *App) *cobra.Command {
	n := &reading{client: &http.Client{Timeout: 30 * time.Second}}
	cmd := &cobra.Command{
		Use:   "node",
		Short: "Read the Kubernetes node this runs on for the cluster's collector",
		Long: `Read the kernel of the Kubernetes node this runs on and tell the cluster's collector, which runs
smm collector run --cluster --nodes. Run it in a pod on every node, which a DaemonSet does.

It reads the kernel's version, which modules are loaded and what the processor can do. A container
without extra rights can see those. To know which other modules the kernel could load, mount the
node's /lib/modules folder read-only at the same path. Without it, a problem in a module that isn't
loaded can't be ruled out.

It shows who it is with a token that Kubernetes makes for the pod. The pod needs one for the
audience "` + collect.NodeAudience + `", which is no use for anything else.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			n.to = cmp.Or(n.to, os.Getenv("SMM_NODE_COLLECTOR"))
			if u, err := url.Parse(n.to); err != nil || u.Host == "" || u.Scheme != "http" && u.Scheme != "https" {
				return fmt.Errorf("where's the cluster's collector? Give its address with --to, such as http://smm-collector%s, not %q", nodesPort, n.to)
			}
			n.read = collect.Machines{}.Node
			n.say = func(format string, a ...any) { fmt.Fprintf(app.Err, format+"\n", a...) }
			return n.run(cmd.Context())
		},
	}
	cmd.Flags().StringVar(&n.to, "to", "", "the address of the cluster's collector, such as http://smm-collector"+nodesPort+" (default $SMM_NODE_COLLECTOR)")
	cmd.Flags().StringVar(&n.tokenFile, "token-file", nodeToken, "the file with the token that Kubernetes made for this pod")
	return cmd
}
