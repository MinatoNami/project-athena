package helper

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"
)

var containerPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)

const (
	composeProjectLabel = "com.docker.compose.project"
	athenaProject       = "athena"
	dockerAPIVersion    = "v1.41"
)

type Endpoint struct {
	Aliases    []string        `json:"Aliases,omitempty"`
	IPAMConfig json.RawMessage `json:"IPAMConfig,omitempty"`
}

type ContainerInfo struct {
	ID       string
	Name     string
	Labels   map[string]string
	Networks map[string]Endpoint
}

type Docker interface {
	Inspect(container string) (ContainerInfo, error)
	Disconnect(network, container string) error
	Connect(network, container string, endpoint Endpoint) error
}

type Containers struct {
	Docker Docker
	Extra  []string
}

type containerParams struct {
	Container string `json:"container"`
}

type containerOp struct {
	c    *Containers
	name string
	id   string
}

type containerSnapshot struct {
	ID       string              `json:"id"`
	Networks map[string]Endpoint `json:"networks"`
}

func (c *Containers) Prepare(_ string, raw json.RawMessage) (Operation, error) {
	var p containerParams
	if err := decodeParams(raw, &p, "container"); err != nil {
		return nil, err
	}
	if !containerPattern.MatchString(p.Container) {
		return nil, refuse("container must be a plain container name or id")
	}
	return &containerOp{c: c, name: p.Container}, nil
}

func (c *Containers) athenas(info ContainerInfo) bool {
	name := strings.TrimPrefix(info.Name, "/")
	if strings.HasPrefix(strings.ToLower(name), "athena") {
		return true
	}
	if info.Labels[composeProjectLabel] == athenaProject {
		return true
	}
	for key := range info.Labels {
		if strings.HasPrefix(key, "org.athena.") {
			return true
		}
	}
	for _, extra := range c.Extra {
		if name == extra || strings.HasPrefix(info.ID, extra) {
			return true
		}
	}
	return false
}

func (o *containerOp) inspect(ref string) (ContainerInfo, error) {
	if o.c.Docker == nil {
		return ContainerInfo{}, refuse("the helper has no Docker API socket configured")
	}
	return o.c.Docker.Inspect(ref)
}

// A name can move to a replacement container, so everything after preflight
// addresses the container by the ID that preflight checked.
func (o *containerOp) inspectID(id string) (ContainerInfo, error) {
	if id == "" {
		return ContainerInfo{}, fmt.Errorf("no container id is recorded for %s", o.name)
	}
	info, err := o.inspect(id)
	if err != nil {
		return ContainerInfo{}, fmt.Errorf("container %s (%s): %w", o.name, id, err)
	}
	if info.ID != id {
		return ContainerInfo{}, fmt.Errorf("docker answered with container %s, not %s", info.ID, id)
	}
	return info, nil
}

func (o *containerOp) Preflight() error {
	info, err := o.inspect(o.name)
	if err != nil {
		var refusal *Refusal
		if ok := asRefusal(err, &refusal); ok {
			return refusal
		}
		return refuse("cannot inspect container %s: %v", o.name, err)
	}
	if info.ID == "" {
		return refuse("docker returned no id for container %s", o.name)
	}
	if o.c.athenas(info) {
		return refuse("%s is part of Athena and cannot be isolated", o.name)
	}
	for network := range info.Networks {
		if network == "host" {
			return refuse("%s uses the host network and cannot be isolated by detaching it", o.name)
		}
	}
	o.id = info.ID
	return nil
}

func (o *containerOp) Snapshot() (json.RawMessage, error) {
	info, err := o.inspectID(o.id)
	if err != nil {
		return nil, err
	}
	return mustJSON(containerSnapshot{ID: info.ID, Networks: info.Networks}), nil
}

func attached(info ContainerInfo) []string {
	var names []string
	for network := range info.Networks {
		if network != "none" {
			names = append(names, network)
		}
	}
	sort.Strings(names)
	return names
}

func (o *containerOp) Apply() error {
	info, err := o.inspectID(o.id)
	if err != nil {
		return err
	}
	for _, network := range attached(info) {
		if err := o.c.Docker.Disconnect(network, info.ID); err != nil {
			return err
		}
	}
	return nil
}

func readContainerSnapshot(snapshot json.RawMessage) (containerSnapshot, error) {
	var before containerSnapshot
	if err := json.Unmarshal(snapshot, &before); err != nil {
		return before, fmt.Errorf("the network snapshot is unreadable: %w", err)
	}
	return before, nil
}

func (o *containerOp) Verify(snapshot json.RawMessage) (bool, error) {
	before, err := readContainerSnapshot(snapshot)
	if err != nil {
		return false, err
	}
	info, err := o.inspectID(before.ID)
	if err != nil {
		return false, err
	}
	return len(attached(info)) == 0, nil
}

func (o *containerOp) Rollback(snapshot json.RawMessage) error {
	before, err := readContainerSnapshot(snapshot)
	if err != nil {
		return err
	}
	info, err := o.inspectID(before.ID)
	if err != nil {
		return err
	}
	names := make([]string, 0, len(before.Networks))
	for network := range before.Networks {
		names = append(names, network)
	}
	sort.Strings(names)
	for _, network := range names {
		if network == "none" {
			continue
		}
		if _, ok := info.Networks[network]; ok {
			continue
		}
		if err := o.c.Docker.Connect(network, info.ID, before.Networks[network]); err != nil {
			return err
		}
	}
	after, err := o.inspectID(before.ID)
	if err != nil {
		return err
	}
	for _, network := range names {
		if _, ok := after.Networks[network]; !ok && network != "none" {
			return fmt.Errorf("%s did not rejoin network %s", o.name, network)
		}
	}
	return nil
}

func asRefusal(err error, target **Refusal) bool {
	r, ok := err.(*Refusal)
	if ok {
		*target = r
	}
	return ok
}

type DockerSocket struct {
	client *http.Client
}

func NewDockerSocket(path string) *DockerSocket {
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", path)
		},
	}
	return &DockerSocket{client: &http.Client{Transport: transport, Timeout: 60 * time.Second}}
}

func (d *DockerSocket) call(method, path string, body any, out any) error {
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, "http://docker/"+dockerAPIVersion+path, reader)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := d.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	payload, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode == http.StatusNotFound {
		return refuse("docker: not found")
	}
	if resp.StatusCode >= 300 {
		return fmt.Errorf("docker %s %s returned %d: %s", method, path, resp.StatusCode,
			strings.TrimSpace(string(payload)))
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(payload, out)
}

func (d *DockerSocket) Inspect(container string) (ContainerInfo, error) {
	var raw struct {
		ID     string `json:"Id"`
		Name   string `json:"Name"`
		Config struct {
			Labels map[string]string `json:"Labels"`
		} `json:"Config"`
		NetworkSettings struct {
			Networks map[string]Endpoint `json:"Networks"`
		} `json:"NetworkSettings"`
	}
	if err := d.call(http.MethodGet, "/containers/"+url.PathEscape(container)+"/json", nil, &raw); err != nil {
		return ContainerInfo{}, err
	}
	return ContainerInfo{
		ID: raw.ID, Name: raw.Name, Labels: raw.Config.Labels,
		Networks: raw.NetworkSettings.Networks,
	}, nil
}

func (d *DockerSocket) Disconnect(network, container string) error {
	return d.call(http.MethodPost, "/networks/"+url.PathEscape(network)+"/disconnect",
		map[string]any{"Container": container, "Force": true}, nil)
}

func (d *DockerSocket) Connect(network, container string, endpoint Endpoint) error {
	return d.call(http.MethodPost, "/networks/"+url.PathEscape(network)+"/connect",
		map[string]any{"Container": container, "EndpointConfig": endpoint}, nil)
}
