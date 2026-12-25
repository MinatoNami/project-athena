package collect

import (
	"bufio"
	"bytes"
	"debug/macho"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	swVersPath          = "/usr/bin/sw_vers"
	ioregPath           = "/usr/sbin/ioreg"
	unamePath           = "/usr/bin/uname"
	lsofPath            = "/usr/sbin/lsof"
	launchctlPath       = "/bin/launchctl"
	logPath             = "/usr/bin/log"
	maxMetadataBytes    = 64 << 10
	maxPackageJSONBytes = 1 << 20
	unifiedLogTimeout   = 3 * time.Minute
	defaultAuthWindow   = 60
	maxAuthWindow       = 1440
	unifiedLogTimeFmt   = "2006-01-02 15:04:05.999999-0700"
	machoUUIDCommand    = 0x1b
)

var MaxDarwinPackages = 20000

var homebrewPrefixes = []string{"/opt/homebrew", "/usr/local"}

var DarwinSitePackagesPatterns = []string{
	"/opt/homebrew/lib/python3*/site-packages",
	"/usr/local/lib/python3*/site-packages",
	"/opt/homebrew/Cellar/python@3*/*/Frameworks/Python.framework/Versions/3*/lib/python3*/site-packages",
	"/usr/local/Cellar/python@3*/*/Frameworks/Python.framework/Versions/3*/lib/python3*/site-packages",
	"/Library/Frameworks/Python.framework/Versions/3*/lib/python3*/site-packages",
	"/Library/Python/3*/site-packages",
	"/Library/Developer/CommandLineTools/Library/Frameworks/Python3.framework/Versions/3*/lib/python3*/site-packages",
	"/Applications/Xcode.app/Contents/Developer/Library/Frameworks/Python3.framework/Versions/3*/lib/python3*/site-packages",
}

var DarwinNodeModulesDirs = []string{"/opt/homebrew/lib/node_modules", "/usr/local/lib/node_modules"}

const unifiedLogPredicate = `process == "sshd" OR process == "sshd-session" OR process == "sudo" OR process == "su"` +
	` OR (process == "authd" AND (eventMessage BEGINSWITH "Failed to authorize right"` +
	` OR eventMessage CONTAINS "authenticated as user" OR eventMessage CONTAINS[c] "failed to authenticate"))` +
	` OR (process == "loginwindow" AND eventMessage CONTAINS "_numFailedAuthAttempts" AND NOT eventMessage ENDSWITH "= 0")`

func isDarwin() bool {
	return runtime.GOOS == "darwin"
}

func darwinSystemInfo(info *Info) {
	if kernel, err := run(unamePath, "-r"); err == nil {
		info.Kernel = strings.TrimSpace(kernel)
	}
	if out, err := run(swVersPath); err == nil {
		name, version, build := parseSwVers(out)
		info.OSID = "macos"
		info.OSVersionID = version
		info.OSBuild = build
		info.OSVersion = strings.TrimSpace(name + " " + version)
	}
	info.HardwareUUID = info.MachineID
}

func parseSwVers(out string) (name, version, build string) {
	for _, line := range strings.Split(out, "\n") {
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		value = strings.TrimSpace(value)
		switch strings.TrimSpace(key) {
		case "ProductName":
			name = value
		case "ProductVersion":
			version = value
		case "BuildVersion":
			build = value
		}
	}
	return name, version, build
}

func darwinMachineID() string {
	out, err := run(ioregPath, "-rd1", "-c", "IOPlatformExpertDevice")
	if err != nil {
		return ""
	}
	return parseIOPlatformUUID(out)
}

var ioPlatformUUID = regexp.MustCompile(`"IOPlatformUUID"\s*=\s*"([0-9A-Fa-f-]{36})"`)

func parseIOPlatformUUID(out string) string {
	if m := ioPlatformUUID.FindStringSubmatch(out); m != nil {
		return strings.ToLower(m[1])
	}
	return ""
}

func darwinPackages() ([]Package, error) {
	var prefixes []string
	for _, prefix := range homebrewPrefixes {
		if info, err := os.Stat(filepath.Join(prefix, "bin", "brew")); err == nil && info.Mode().IsRegular() {
			prefixes = append(prefixes, prefix)
		}
	}
	return collectDarwinPackages(prefixes, expandRealDirs(DarwinSitePackagesPatterns), DarwinNodeModulesDirs)
}

func collectDarwinPackages(brewPrefixes, siteDirs, nodeModules []string) ([]Package, error) {
	pkgs := []Package{}
	for _, prefix := range brewPrefixes {
		found, err := brewPackages(prefix)
		if err != nil {
			return nil, err
		}
		pkgs = append(pkgs, found...)
	}
	for _, dir := range siteDirs {
		found, err := pythonPackages(dir)
		if err != nil {
			return nil, err
		}
		pkgs = append(pkgs, found...)
	}
	for _, dir := range nodeModules {
		found, err := npmPackages(dir)
		if err != nil {
			return nil, err
		}
		pkgs = append(pkgs, found...)
	}
	pkgs = dedupePackages(pkgs)
	if len(pkgs) > MaxDarwinPackages {
		return nil, fmt.Errorf("%d packages found, more than the %d this agent reports", len(pkgs), MaxDarwinPackages)
	}
	return pkgs, nil
}

func dedupePackages(pkgs []Package) []Package {
	seen := map[[3]string]bool{}
	out := []Package{}
	for _, p := range pkgs {
		key := [3]string{p.Source, p.Name, p.Version}
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Source != out[j].Source {
			return out[i].Source < out[j].Source
		}
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].Version < out[j].Version
	})
	return out
}

func expandRealDirs(patterns []string) []string {
	seen := map[string]bool{}
	dirs := []string{}
	for _, dir := range expandPatterns(patterns) {
		real, err := filepath.EvalSymlinks(dir)
		if err != nil || seen[real] {
			continue
		}
		seen[real] = true
		dirs = append(dirs, dir)
	}
	return dirs
}

func readDirIfPresent(dir string) ([]os.DirEntry, error) {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("cannot read %s: %s", dir, errorReason(err))
	}
	return entries, nil
}

func visibleDirs(entries []os.DirEntry) []string {
	var names []string
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".") || !e.IsDir() {
			continue
		}
		names = append(names, e.Name())
	}
	return names
}

func brewPackages(prefix string) ([]Package, error) {
	var pkgs []Package
	for _, root := range []string{filepath.Join(prefix, "Cellar"), filepath.Join(prefix, "Caskroom")} {
		entries, err := readDirIfPresent(root)
		if err != nil {
			return nil, err
		}
		for _, name := range visibleDirs(entries) {
			versions, err := readDirIfPresent(filepath.Join(root, name))
			if err != nil {
				return nil, err
			}
			for _, version := range visibleDirs(versions) {
				pkgs = append(pkgs, Package{Name: name, Version: version, Source: "brew"})
			}
		}
	}
	return pkgs, nil
}

func pythonPackages(dir string) ([]Package, error) {
	entries, err := readDirIfPresent(dir)
	if err != nil {
		return nil, err
	}
	var pkgs []Package
	for _, e := range entries {
		var metadata string
		switch {
		case strings.HasSuffix(e.Name(), ".dist-info"):
			metadata = filepath.Join(dir, e.Name(), "METADATA")
		case strings.HasSuffix(e.Name(), ".egg-info") && e.IsDir():
			metadata = filepath.Join(dir, e.Name(), "PKG-INFO")
		case strings.HasSuffix(e.Name(), ".egg-info"):
			metadata = filepath.Join(dir, e.Name())
		default:
			continue
		}
		name, version := "", ""
		if data, err := readBounded(metadata, maxMetadataBytes); err == nil {
			name, version = parsePythonMetadata(data)
		} else if !errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("cannot read %s: %s", metadata, errorReason(err))
		}
		if name == "" || version == "" {
			name, version = distNameVersion(e.Name())
		}
		if name == "" || version == "" {
			continue
		}
		pkgs = append(pkgs, Package{Name: name, Version: version, Source: "pypi"})
	}
	return pkgs, nil
}

func parsePythonMetadata(data []byte) (name, version string) {
	s := bufio.NewScanner(bytes.NewReader(data))
	s.Buffer(make([]byte, 0, 4096), maxMetadataBytes)
	for s.Scan() {
		line := strings.TrimRight(s.Text(), "\r")
		if line == "" {
			break
		}
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(key)) {
		case "name":
			if name == "" {
				name = strings.TrimSpace(value)
			}
		case "version":
			if version == "" {
				version = strings.TrimSpace(value)
			}
		}
	}
	return name, version
}

func distNameVersion(entry string) (name, version string) {
	base := strings.TrimSuffix(strings.TrimSuffix(entry, ".dist-info"), ".egg-info")
	name, rest, ok := strings.Cut(base, "-")
	if !ok || name == "" || rest == "" {
		return "", ""
	}
	version, _, _ = strings.Cut(rest, "-")
	return name, version
}

func linkedDirs(root string, entries []os.DirEntry) []string {
	var names []string
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".") {
			continue
		}
		if info, err := os.Stat(filepath.Join(root, e.Name())); err == nil && info.IsDir() {
			names = append(names, e.Name())
		}
	}
	return names
}

func npmPackages(root string) ([]Package, error) {
	entries, err := readDirIfPresent(root)
	if err != nil {
		return nil, err
	}
	var pkgs []Package
	for _, name := range linkedDirs(root, entries) {
		dirs := []string{filepath.Join(root, name)}
		if strings.HasPrefix(name, "@") {
			scope := dirs[0]
			scoped, err := readDirIfPresent(scope)
			if err != nil {
				return nil, err
			}
			dirs = nil
			for _, sub := range linkedDirs(scope, scoped) {
				dirs = append(dirs, filepath.Join(scope, sub))
			}
		}
		for _, dir := range dirs {
			manifest := filepath.Join(dir, "package.json")
			data, err := readBounded(followLinks(manifest), maxPackageJSONBytes)
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			if err != nil {
				return nil, fmt.Errorf("cannot read %s: %s", manifest, errorReason(err))
			}
			if p, ok := parsePackageJSON(data); ok {
				pkgs = append(pkgs, p)
			}
		}
	}
	return pkgs, nil
}

func parsePackageJSON(data []byte) (Package, bool) {
	var manifest struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	}
	if json.Unmarshal(data, &manifest) != nil {
		return Package{}, false
	}
	name, version := strings.TrimSpace(manifest.Name), strings.TrimSpace(manifest.Version)
	if name == "" || version == "" {
		return Package{}, false
	}
	return Package{Name: name, Version: version, Source: "npm"}, true
}

func followLinks(path string) string {
	if real, err := filepath.EvalSymlinks(path); err == nil {
		return real
	}
	return path
}

func readBounded(path string, limit int64) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fs.ErrNotExist
	}
	f, err := openRegular(path, info)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, limit))
}

func darwinPorts() ([]Port, error) {
	out, err := run(lsofPath, "-nP", "-w", "+c", "0", "-iTCP", "-sTCP:LISTEN", "-iUDP", "-F", "pcftPn")
	if err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) && exit.ExitCode() == 1 && strings.TrimSpace(out) == "" {
			return []Port{}, nil
		}
		return nil, fmt.Errorf("lsof unavailable: %w", err)
	}
	return parseLsof(out), nil
}

func parseLsof(out string) []Port {
	ports := []Port{}
	seen := map[Port]bool{}
	command, family, proto := "", "", ""
	flush := func(name string) {
		if name == "" || strings.Contains(name, "->") {
			return
		}
		idx := strings.LastIndex(name, ":")
		if idx < 0 {
			return
		}
		port, err := strconv.Atoi(name[idx+1:])
		if err != nil || port <= 0 || port > 65535 {
			return
		}
		address := name[:idx]
		if address == "*" {
			address = "0.0.0.0"
			if family == "IPv6" {
				address = "[::]"
			}
		}
		p := Port{Protocol: strings.ToLower(proto), Address: address, Port: port, Process: command}
		if (p.Protocol != "tcp" && p.Protocol != "udp") || seen[p] {
			return
		}
		seen[p] = true
		ports = append(ports, p)
	}
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimRight(line, "\r")
		if line == "" {
			continue
		}
		value := line[1:]
		switch line[0] {
		case 'p':
			command, family, proto = "", "", ""
		case 'c':
			command = value
		case 'f':
			family, proto = "", ""
		case 't':
			family = value
		case 'P':
			proto = value
		case 'n':
			flush(value)
		}
	}
	return ports
}

func darwinServices() ([]Service, error) {
	out, err := run(launchctlPath, "list")
	if err != nil {
		return nil, fmt.Errorf("launchctl unavailable: %w", err)
	}
	return parseLaunchctlList(out), nil
}

func parseLaunchctlList(out string) []Service {
	services := []Service{}
	for _, line := range strings.Split(out, "\n") {
		fields := strings.SplitN(strings.TrimRight(line, "\r"), "\t", 3)
		if len(fields) != 3 || fields[0] == "PID" {
			continue
		}
		label := strings.TrimSpace(fields[2])
		status, err := strconv.Atoi(strings.TrimSpace(fields[1]))
		if label == "" || err != nil {
			continue
		}
		svc := Service{Name: label}
		switch {
		case isPID(fields[0]):
			svc.Active, svc.Sub = "active", "running"
		case status == 0:
			svc.Active, svc.Sub = "inactive", "dead"
		case status < 0:
			svc.Active, svc.Sub = "failed", "signal "+strconv.Itoa(-status)
		default:
			svc.Active, svc.Sub = "failed", "exit "+strconv.Itoa(status)
		}
		services = append(services, svc)
	}
	return services
}

func isPID(field string) bool {
	pid, err := strconv.Atoi(strings.TrimSpace(field))
	return err == nil && pid > 0
}

func authWindowMinutes(args map[string]any) (int, error) {
	raw, ok := args["window_minutes"]
	if !ok || raw == nil {
		return defaultAuthWindow, nil
	}
	value, ok := raw.(float64)
	if !ok || value != float64(int(value)) || value < 1 || value > maxAuthWindow {
		return 0, fmt.Errorf("window_minutes must be a whole number from 1 to %d", maxAuthWindow)
	}
	return int(value), nil
}

func darwinAuthEvents(args map[string]any) (AuthReport, error) {
	window, err := authWindowMinutes(args)
	if err != nil {
		return AuthReport{}, err
	}
	out, truncated, err := runLimited(unifiedLogTimeout, maxCommandOutputBytes, logPath, "show",
		"--style", "json", "--last", strconv.Itoa(window)+"m", "--predicate", unifiedLogPredicate)
	if err != nil {
		return AuthReport{}, fmt.Errorf("cannot read the unified log with %s show: %w", logPath, err)
	}
	if truncated {
		return AuthReport{}, fmt.Errorf("%s show output exceeded %d bytes", logPath, maxCommandOutputBytes)
	}
	return parseUnifiedLog(out)
}

type unifiedLogEntry struct {
	Timestamp        string `json:"timestamp"`
	MachTimestamp    uint64 `json:"machTimestamp"`
	ThreadID         uint64 `json:"threadID"`
	ProcessID        int    `json:"processID"`
	ProcessImagePath string `json:"processImagePath"`
	EventMessage     string `json:"eventMessage"`
	EventType        string `json:"eventType"`
}

func parseUnifiedLog(out string) (AuthReport, error) {
	report := AuthReport{Source: "unified_log", Events: []AuthEvent{}}
	if strings.TrimSpace(out) == "" {
		return report, nil
	}
	dec := json.NewDecoder(strings.NewReader(out))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('[') {
		return AuthReport{}, fmt.Errorf("unified log output is not a JSON array")
	}
	for dec.More() {
		var raw json.RawMessage
		if dec.Decode(&raw) != nil {
			break
		}
		event, ok, relevant := unifiedLogEvent(raw)
		if !relevant {
			continue
		}
		if !ok {
			report.Malformed++
			continue
		}
		report.Events = append(report.Events, event)
	}
	if tok, err := dec.Token(); err != nil || tok != json.Delim(']') {
		report.Truncated = true
	}
	if len(report.Events) > MaxAuthEvents {
		report.Truncated = true
		report.Events = report.Events[len(report.Events)-MaxAuthEvents:]
	}
	return report, nil
}

func unifiedLogEvent(raw json.RawMessage) (AuthEvent, bool, bool) {
	var entry unifiedLogEntry
	if json.Unmarshal(raw, &entry) != nil {
		return AuthEvent{}, false, true
	}
	if entry.EventType != "logEvent" {
		return AuthEvent{}, false, false
	}
	ts, err := time.Parse(unifiedLogTimeFmt, entry.Timestamp)
	if err != nil {
		return AuthEvent{}, false, true
	}
	return AuthEvent{
		Cursor: fmt.Sprintf("unified_log:%d:%d:%d:%d",
			ts.UnixMicro(), entry.MachTimestamp, entry.ProcessID, entry.ThreadID),
		Timestamp:  strconv.FormatInt(ts.UnixMicro(), 10),
		Identifier: truncateUTF8(strings.ToValidUTF8(filepath.Base(entry.ProcessImagePath), "?"), 64),
		PID:        entry.ProcessID,
		Message:    truncateUTF8(strings.ToValidUTF8(entry.EventMessage, "?"), MaxAuthMessageBytes),
	}, true, true
}

func brewBinaries(prefixes []string) []candidate {
	var out []candidate
	for _, prefix := range prefixes {
		cellar := filepath.Join(prefix, "Cellar")
		formulae, err := os.ReadDir(cellar)
		if err != nil {
			continue
		}
		for _, name := range visibleDirs(formulae) {
			versions, err := os.ReadDir(filepath.Join(cellar, name))
			if err != nil {
				continue
			}
			for _, version := range visibleDirs(versions) {
				for _, sub := range []string{"bin", "sbin"} {
					dir := filepath.Join(cellar, name, version, sub)
					files, err := os.ReadDir(dir)
					if err != nil {
						continue
					}
					for _, f := range files {
						out = append(out, candidate{path: filepath.Join(dir, f.Name()), source: "package", pkg: name})
					}
				}
			}
		}
	}
	return out
}

func machoBuildID(f io.ReaderAt) (string, bool) {
	if fat, err := macho.NewFatFile(f); err == nil {
		defer fat.Close()
		if len(fat.Arches) == 0 {
			return "", true
		}
		chosen := fat.Arches[0].File
		for _, arch := range fat.Arches {
			if machoArch(arch.Cpu) == runtime.GOARCH {
				chosen = arch.File
			}
		}
		return machoUUID(chosen), true
	}
	mf, err := macho.NewFile(f)
	if err != nil {
		return "", false
	}
	defer mf.Close()
	return machoUUID(mf), true
}

func machoArch(cpu macho.Cpu) string {
	switch cpu {
	case macho.CpuArm64:
		return "arm64"
	case macho.CpuAmd64:
		return "amd64"
	}
	return ""
}

func machoUUID(f *macho.File) string {
	for _, load := range f.Loads {
		raw := load.Raw()
		if len(raw) >= 24 && f.ByteOrder.Uint32(raw[0:4]) == machoUUIDCommand {
			return hex.EncodeToString(raw[8:24])
		}
	}
	return ""
}

func isMachOMagic(magic []byte) bool {
	switch string(magic) {
	case "\xcf\xfa\xed\xfe", "\xce\xfa\xed\xfe", "\xfe\xed\xfa\xcf", "\xfe\xed\xfa\xce", "\xca\xfe\xba\xbe":
		return true
	}
	return false
}
