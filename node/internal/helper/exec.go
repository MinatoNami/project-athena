package helper

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"
)

const (
	commandTimeout   = 10 * time.Minute
	maxCommandOutput = 4 << 20
)

var binaries = map[string][]string{
	"nft":        {"/usr/sbin/nft", "/sbin/nft"},
	"systemctl":  {"/usr/bin/systemctl", "/bin/systemctl"},
	"apt-get":    {"/usr/bin/apt-get"},
	"apt-mark":   {"/usr/bin/apt-mark"},
	"dpkg-query": {"/usr/bin/dpkg-query"},
	"dnf":        {"/usr/bin/dnf"},
	"rpm":        {"/usr/bin/rpm", "/bin/rpm"},
	"tetra":      {"/usr/bin/tetra", "/usr/local/bin/tetra"},
}

var commandEnv = []string{
	"PATH=/usr/sbin:/usr/bin:/sbin:/bin",
	"LC_ALL=C",
	"DEBIAN_FRONTEND=noninteractive",
}

type Runner interface {
	Run(name string, args ...string) (string, error)
	Have(name string) bool
}

type SystemRunner struct {
	Timeout time.Duration
}

func resolve(name string) (string, error) {
	paths, ok := binaries[name]
	if !ok {
		return "", fmt.Errorf("%s is not a binary the helper may run", name)
	}
	for _, path := range paths {
		if info, err := os.Stat(path); err == nil && info.Mode().IsRegular() {
			return path, nil
		}
	}
	return "", fmt.Errorf("%s is not installed", name)
}

func (SystemRunner) Have(name string) bool {
	_, err := resolve(name)
	return err == nil
}

type limitedBuffer struct {
	buf   bytes.Buffer
	limit int
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	if room := l.limit - l.buf.Len(); room > 0 {
		if len(p) > room {
			l.buf.Write(p[:room])
		} else {
			l.buf.Write(p)
		}
	}
	return len(p), nil
}

func (r SystemRunner) Run(name string, args ...string) (string, error) {
	path, err := resolve(name)
	if err != nil {
		return "", err
	}
	timeout := r.Timeout
	if timeout <= 0 {
		timeout = commandTimeout
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Env = commandEnv
	cmd.Dir = "/"
	stdout := &limitedBuffer{limit: maxCommandOutput}
	stderr := &limitedBuffer{limit: 64 << 10}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	if err := cmd.Run(); err != nil {
		detail := strings.TrimSpace(stderr.buf.String())
		if len(detail) > 400 {
			detail = detail[:400]
		}
		return stdout.buf.String(), fmt.Errorf("%s %s: %v: %s", name, firstArg(args), err, detail)
	}
	return stdout.buf.String(), nil
}

func firstArg(args []string) string {
	if len(args) == 0 {
		return ""
	}
	return args[0]
}
