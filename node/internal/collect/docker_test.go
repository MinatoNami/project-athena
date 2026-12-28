package collect

import (
	"net"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func fakeDocker(t *testing.T, images, containers string, status int) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "dk") // a unix socket path must stay short
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	path := filepath.Join(dir, "d.sock")
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	reply := func(body string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet {
				t.Errorf("%s %s: the collector must only read", r.Method, r.URL)
			}
			w.WriteHeader(status)
			w.Write([]byte(body))
		}
	}
	mux.HandleFunc("/images/json", reply(images))
	mux.HandleFunc("/containers/json", reply(containers))
	server := &http.Server{Handler: mux}
	go server.Serve(listener)
	t.Cleanup(func() { server.Close() })
	return path
}

const imageDigest = "sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76"

func TestDockerIsReadWithoutTheDockerCommand(t *testing.T) {
	path := fakeDocker(t, `[
	  {"Id":"`+imageDigest+`","RepoTags":["reg.local:5000/py:3.12","reg.local:5000/py:3"],"RepoDigests":["reg.local:5000/py@`+imageDigest+`"]},
	  {"Id":"`+imageDigest+`","RepoTags":[],"RepoDigests":["old@`+imageDigest+`"]},
	  {"Id":"`+imageDigest+`","RepoTags":["local:dev"],"RepoDigests":null}]`, `[
	  {"Id":"2d75dc2ccfc9523ac42f","Names":["/web"],"Image":"reg.local:5000/py:3","State":"running",
	   "Ports":[{"IP":"::","PrivatePort":80,"PublicPort":8080,"Type":"tcp"},{"IP":"0.0.0.0","PrivatePort":80,"PublicPort":8080,"Type":"tcp"},{"PrivatePort":443,"Type":"tcp"}]},
	  {"Id":"b04ce8d820d6","Names":["/gone"],"Image":"`+imageDigest+`","State":"exited","Ports":[]},
	  {"Id":"bc8a87be5369","Names":["/pinned"],"Image":"nginx:1.18@`+imageDigest+`","State":"exited","Ports":[]},
	  {"Id":"760a9692d7e7","Names":["/untagged"],"Image":"reg.local:5000/px@sha256:00","ImageID":"`+imageDigest+`","State":"exited","Ports":[]}]`, 200)
	t.Setenv("PATH", t.TempDir())
	t.Setenv("DOCKER_HOST", "unix://"+path)

	got, err := Docker()
	if err != nil {
		t.Fatal(err)
	}
	id := "df5f432edede"
	want := DockerState{
		Images: []DockerImage{
			{ID: id, Digest: imageDigest, Repository: "reg.local:5000/py", Tag: "3.12"},
			{ID: id, Digest: imageDigest, Repository: "reg.local:5000/py", Tag: "3"},
			{ID: id, Digest: imageDigest, Repository: "old", Tag: "<none>"},
		},
		Containers: []DockerContainer{
			{ID: "2d75dc2ccfc9", Name: "web", Image: "reg.local:5000/py:3", State: "running",
				Ports: "0.0.0.0:8080->80/tcp, 443/tcp, [::]:8080->80/tcp"},
			{ID: "b04ce8d820d6", Name: "gone", Image: id, State: "exited"},
			{ID: "bc8a87be5369", Name: "pinned", Image: "nginx:1.18", State: "exited"},
			{ID: "760a9692d7e7", Name: "untagged", Image: id, State: "exited"},
		},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %+v\nwant %+v", got, want)
	}
}

func TestTheSystemSocketIsUsedOnlyWhenRootPutItThere(t *testing.T) {
	me := uint32(os.Getuid())
	good := fakeDocker(t, `[{"Id":"`+imageDigest+`","RepoTags":["a:1"],"RepoDigests":["a@`+imageDigest+`"]}]`, `[]`, 200)
	link := filepath.Join(filepath.Dir(good), "link.sock")
	if err := os.Symlink(good, link); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{good, link} {
		if state, err := dockerFromSystemSocket(path, nil, me); err != nil || len(state.Images) != 1 {
			t.Errorf("%s: %+v, %v", path, state, err)
		}
		if state, err := dockerFromSystemSocket(path, nil, me+1); err == nil || len(state.Images) != 0 {
			t.Errorf("%s was put there by someone else, got %+v, %v", path, state, err)
		}
	}
	broken := fakeDocker(t, `{}`, `[]`, 500)
	if _, err := dockerFromSystemSocket(broken, nil, me); err == nil || !strings.Contains(err.Error(), "not answering") {
		t.Errorf("a refusing Docker must fail, got %v", err)
	}
}

func TestAUsersSocketIsNamedButNeverBelieved(t *testing.T) {
	planted := fakeDocker(t, `[]`, `[]`, 200)
	missing := filepath.Join(t.TempDir(), "docker.sock")
	_, err := dockerFromSystemSocket(missing, []string{filepath.Dir(planted) + "/*.sock"}, 0)
	if err == nil || !strings.Contains(err.Error(), "DOCKER_HOST=unix://"+planted) {
		t.Errorf("an empty answer from a user's socket must not count, got %v", err)
	}
}

func TestNoDockerIsAFailureNotAnEmptyList(t *testing.T) {
	_, err := dockerFromSystemSocket(filepath.Join(t.TempDir(), "docker.sock"), nil, 0)
	if err == nil || !strings.Contains(err.Error(), "not running or not installed") {
		t.Errorf("got %v", err)
	}
}

func TestDockerEndpoint(t *testing.T) {
	t.Setenv("DOCKER_TLS_VERIFY", "")
	for host, want := range map[string]string{
		"unix:///var/run/docker.sock": "unix /var/run/docker.sock",
		"tcp://docker-proxy:2375":     "tcp docker-proxy:2375",
		"ssh://me@host":               " ",
		"nonsense":                    " ",
	} {
		network, address, err := dockerEndpoint(host)
		if got := network + " " + address; got != want || (err != nil) != (want == " ") {
			t.Errorf("%s: %q, %v", host, got, err)
		}
	}
	t.Setenv("DOCKER_TLS_VERIFY", "1")
	if _, _, err := dockerEndpoint("tcp://remote:2376"); err == nil {
		t.Error("a TLS endpoint must not be dialled in plain text")
	}
}
