package collect

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"
)

const (
	dockerTimeout  = 30 * time.Second
	dockerMaxBytes = 64 << 20
)

// Only root can create this one, as a socket or as a link to a user's socket, so it is an
// administrator's choice of which Docker to believe.
const systemDockerSocket = "/var/run/docker.sock"

// Any user can answer on a socket in their own home, so these are only ever named in an error.
var userDockerSockets = []string{
	"/Users/*/.docker/run/docker.sock",
	"/Users/*/.orbstack/run/docker.sock",
	"/Users/*/.colima/default/docker.sock",
}

// Docker lists local images and containers. Without a docker command on PATH it asks the
// Docker API directly: on macOS the command lives in an app bundle the user can write to, so
// the agent, which runs as root, must not execute it.
func Docker() (DockerState, error) {
	if _, err := exec.LookPath("docker"); err == nil {
		return dockerCLI()
	}
	if host := os.Getenv("DOCKER_HOST"); host != "" {
		network, address, err := dockerEndpoint(host)
		if err != nil {
			return emptyDockerState(), err
		}
		return dockerAPI(network, address)
	}
	return dockerFromSystemSocket(systemDockerSocket, userDockerSockets, 0)
}

func emptyDockerState() DockerState {
	return DockerState{Images: []DockerImage{}, Containers: []DockerContainer{}}
}

func dockerEndpoint(host string) (network, address string, err error) {
	u, err := url.Parse(host)
	if err == nil {
		switch {
		case u.Scheme == "unix" && u.Path != "":
			return "unix", u.Path, nil
		case u.Scheme == "tcp" && u.Host != "" && os.Getenv("DOCKER_TLS_VERIFY") == "":
			return "tcp", u.Host, nil
		}
	}
	return "", "", fmt.Errorf("DOCKER_HOST %q needs the docker command, which is not on PATH", host)
}

// dockerFromSystemSocket reads the Docker at path if owner (root) put it there.
func dockerFromSystemSocket(path string, userSockets []string, owner uint32) (DockerState, error) {
	info, err := os.Lstat(path)
	if err == nil {
		if stat, ok := info.Sys().(*syscall.Stat_t); !ok || stat.Uid != owner {
			return emptyDockerState(), fmt.Errorf("%s was not put there by root, so it is not used", path)
		}
		state, err := dockerAPI("unix", path)
		if err != nil {
			return emptyDockerState(), fmt.Errorf("Docker is installed but not answering: %s: %w", path, err)
		}
		return state, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return emptyDockerState(), err
	}
	for _, pattern := range userSockets {
		if found, _ := filepath.Glob(pattern); len(found) > 0 {
			return emptyDockerState(), fmt.Errorf("%s belongs to a user, so it is not used by itself; "+
				"an administrator can choose it with DOCKER_HOST=unix://%s", found[0], found[0])
		}
	}
	return emptyDockerState(), errors.New("Docker is not running or not installed")
}

type apiImage struct {
	ID          string   `json:"Id"`
	RepoTags    []string `json:"RepoTags"`
	RepoDigests []string `json:"RepoDigests"`
}

type apiContainer struct {
	ID    string   `json:"Id"`
	Names []string `json:"Names"`
	Image string   `json:"Image"`
	// ImageID names the image when Image is only a digest.
	ImageID string    `json:"ImageID"`
	State   string    `json:"State"`
	Ports   []apiPort `json:"Ports"`
}

type apiPort struct {
	IP          string `json:"IP"`
	PrivatePort int    `json:"PrivatePort"`
	PublicPort  int    `json:"PublicPort"`
	Type        string `json:"Type"`
}

func dockerAPI(network, address string) (DockerState, error) {
	state := emptyDockerState()
	client := &http.Client{
		Timeout: dockerTimeout,
		Transport: &http.Transport{
			DisableKeepAlives: true,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, network, address)
			},
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}

	var images []apiImage
	if err := dockerGet(client, "/images/json?digests=1", &images); err != nil {
		return state, err
	}
	var containers []apiContainer
	if err := dockerGet(client, "/containers/json?all=1", &containers); err != nil {
		return state, err
	}
	for _, image := range images {
		state.Images = append(state.Images, imageRows(image)...)
	}
	for _, c := range containers {
		row := DockerContainer{ID: shortID(c.ID), Image: containerImage(c), State: c.State, Ports: portText(c.Ports)}
		names := make([]string, 0, len(c.Names))
		for _, name := range c.Names {
			names = append(names, strings.TrimPrefix(name, "/"))
		}
		row.Name = strings.Join(names, ",")
		state.Containers = append(state.Containers, row)
	}
	return state, nil
}

func dockerGet(client *http.Client, path string, into any) error {
	resp, err := client.Get("http://docker" + path)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("docker API %s answered %s", path, resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, dockerMaxBytes+1))
	if err != nil {
		return err
	}
	if len(body) > dockerMaxBytes {
		return fmt.Errorf("docker API %s output exceeded %d bytes", path, dockerMaxBytes)
	}
	return json.Unmarshal(body, into)
}

// imageRows matches `docker image ls --digests`: one row per tag and digest of a repository.
func imageRows(image apiImage) []DockerImage {
	tags := map[string][]string{}
	for _, ref := range image.RepoTags {
		if i := strings.LastIndex(ref, ":"); i > strings.LastIndex(ref, "/") {
			tags[ref[:i]] = append(tags[ref[:i]], ref[i+1:])
		}
	}
	var rows []DockerImage
	for _, ref := range image.RepoDigests {
		repository, digest, ok := strings.Cut(ref, "@")
		if !ok || !strings.HasPrefix(digest, "sha256:") {
			continue
		}
		named := tags[repository]
		if len(named) == 0 {
			named = []string{"<none>"}
		}
		for _, tag := range named {
			rows = append(rows, DockerImage{ID: shortID(image.ID), Digest: digest, Repository: repository, Tag: tag})
		}
	}
	return rows
}

// containerImage writes the image as `docker ps` does: a tag if there is one, else the short id.
func containerImage(c apiContainer) string {
	name, _, pinned := strings.Cut(c.Image, "@sha256:")
	switch {
	case strings.HasPrefix(c.Image, "sha256:"):
		return shortID(c.Image)
	case pinned && strings.LastIndex(name, ":") <= strings.LastIndex(name, "/"):
		return shortID(c.ImageID)
	}
	return name
}

func shortID(id string) string {
	id = strings.TrimPrefix(id, "sha256:")
	if len(id) > 12 {
		return id[:12]
	}
	return id
}

func portText(ports []apiPort) string {
	seen := map[string]bool{}
	out := []string{}
	for _, p := range ports {
		text := fmt.Sprintf("%d/%s", p.PrivatePort, p.Type)
		if p.PublicPort != 0 {
			host := p.IP
			if strings.Contains(host, ":") {
				host = "[" + host + "]"
			}
			text = fmt.Sprintf("%s:%d->%s", host, p.PublicPort, text)
		}
		if !seen[text] {
			seen[text] = true
			out = append(out, text)
		}
	}
	sort.Strings(out)
	return strings.Join(out, ", ")
}

func dockerCLI() (DockerState, error) {
	state := DockerState{Images: []DockerImage{}, Containers: []DockerContainer{}}

	if out, err := run("docker", "image", "ls", "--digests", "--format",
		"{{.ID}}\t{{.Digest}}\t{{.Repository}}\t{{.Tag}}"); err == nil {
		for _, line := range strings.Split(out, "\n") {
			f := strings.Split(strings.TrimSpace(line), "\t")
			if len(f) < 4 || !strings.HasPrefix(f[1], "sha256:") {
				continue
			}
			state.Images = append(state.Images,
				DockerImage{ID: f[0], Digest: f[1], Repository: f[2], Tag: f[3]})
		}
	} else {
		if host := os.Getenv("DOCKER_HOST"); host != "" {
			return state, fmt.Errorf("docker API at %s unreachable: %w", host, err)
		}
		return state, fmt.Errorf("docker did not answer: %w", err)
	}

	if out, err := run("docker", "ps", "-a", "--format",
		"{{.ID}}\t{{.Names}}\t{{.Image}}\t{{.State}}\t{{.Ports}}"); err == nil {
		for _, line := range strings.Split(out, "\n") {
			f := strings.SplitN(strings.TrimSpace(line), "\t", 5)
			if len(f) < 4 {
				continue
			}
			ports := ""
			if len(f) == 5 {
				ports = f[4]
			}
			state.Containers = append(state.Containers,
				DockerContainer{ID: f[0], Name: f[1], Image: f[2], State: f[3], Ports: ports})
		}
	}
	return state, nil
}
