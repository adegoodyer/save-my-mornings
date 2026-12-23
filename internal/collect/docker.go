package collect

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/adegoodyer/save-my-mornings/internal/assess"
)

// Docker reads the containers running on this machine through Docker's socket. What's in each
// one's image is read with Syft. Using the socket is as good as being an administrator, so a collector
// only does this with --docker.
type Docker struct {
	Socket string // /var/run/docker.sock, unless DOCKER_HOST names a unix socket
	Syft   Syft
}

// container is what Docker's API says about one running container.
type dockerContainer struct {
	ID      string   `json:"Id"`
	Names   []string `json:"Names"`
	Image   string   `json:"Image"`
	ImageID string   `json:"ImageID"`
	Ports   []struct {
		IP          string `json:"IP"`
		PrivatePort int    `json:"PrivatePort"`
		PublicPort  int    `json:"PublicPort"`
		Type        string `json:"Type"`
	} `json:"Ports"`
}

func (d Docker) socket() string {
	if d.Socket != "" {
		return d.Socket
	}
	if h, ok := strings.CutPrefix(os.Getenv("DOCKER_HOST"), "unix://"); ok {
		return h
	}
	return "/var/run/docker.sock"
}

func (d Docker) running(ctx context.Context) ([]dockerContainer, error) {
	client := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", d.socket())
		},
	}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://docker/containers/json", nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("the socket %s can't be read, so the containers aren't covered: %w. The collector's user has to be in the docker group", d.socket(), err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return nil, fmt.Errorf("Docker answered %s: %s", resp.Status, strings.TrimSpace(string(b)))
	}
	var cs []dockerContainer
	if err := json.NewDecoder(io.LimitReader(resp.Body, 16<<20)).Decode(&cs); err != nil {
		return nil, fmt.Errorf("the list of containers: %w", err)
	}
	sort.Slice(cs, func(i, j int) bool { return containerName(cs[i]) < containerName(cs[j]) })
	return cs, nil
}

func containerName(c dockerContainer) string {
	if len(c.Names) > 0 {
		return strings.TrimPrefix(c.Names[0], "/")
	}
	return c.ID[:min(12, len(c.ID))]
}

// Fingerprint changes when containers start or stop or one runs another image, so that the
// collector reports again.
func (d Docker) Fingerprint(ctx context.Context) string {
	cs, err := d.running(ctx)
	if err != nil {
		return "docker: " + err.Error()
	}
	var b strings.Builder
	for _, c := range cs {
		fmt.Fprintf(&b, "%s %s %s\n", c.ID, c.ImageID, containerName(c))
	}
	return b.String()
}

// Containers gives an inventory for each running container, named as Docker names it. Each image
// is scanned once, however many containers run it.
func (d Docker) Containers(ctx context.Context) ([]Inventory, []string, error) {
	cs, err := d.running(ctx)
	if err != nil {
		return nil, nil, err
	}
	scanned := map[string]Inventory{}
	failed := map[string]error{}
	var out []Inventory
	var gaps []string
	for _, c := range cs {
		if _, ok := scanned[c.ImageID]; !ok && failed[c.ImageID] == nil {
			inv, err := d.Syft.image(ctx, "docker:"+c.ImageID, c.Image)
			if err != nil {
				failed[c.ImageID] = err
			} else {
				scanned[c.ImageID] = inv
			}
		}
		if err := failed[c.ImageID]; err != nil {
			gaps = append(gaps, fmt.Sprintf("container %s couldn't be read: %v", containerName(c), err))
			continue
		}
		inv := scanned[c.ImageID]
		inv.Name = containerName(c)
		inv.Packages = slices.Clone(inv.Packages)
		inv.Context = append(slices.Clone(inv.Context), assess.Fact{Kind: "exposure", Text: published(c)})
		out = append(out, inv)
	}
	return out, gaps, nil
}

// published says who can reach a container: the ports it's given on the machine, if any.
func published(c dockerContainer) string {
	var ports []string
	for _, p := range c.Ports {
		if p.PublicPort == 0 {
			continue
		}
		ip := p.IP
		if ip == "" {
			ip = "0.0.0.0"
		}
		ports = append(ports, fmt.Sprintf("%s:%d->%d/%s", ip, p.PublicPort, p.PrivatePort, p.Type))
	}
	if len(ports) == 0 {
		return "the container publishes no ports on the machine, so only other containers on its Docker networks can reach it"
	}
	slices.Sort(ports)
	ports = slices.Compact(ports)
	return "the container is published on the machine's ports " + strings.Join(ports, ", ") + ". Whether the machine itself can be reached from outside isn't known from this"
}
