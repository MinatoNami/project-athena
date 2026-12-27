package collect

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"
)

func sample(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "darwin", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestParseSwVersReadsNameVersionAndBuild(t *testing.T) {
	name, version, build := parseSwVers(sample(t, "sw_vers.txt"))
	if name != "macOS" || !regexp.MustCompile(`^\d+\.\d+`).MatchString(version) || build == "" {
		t.Fatalf("got %q %q %q", name, version, build)
	}
	if n, v, b := parseSwVers("garbage\n"); n != "" || v != "" || b != "" {
		t.Fatal("unparseable output must yield nothing")
	}
}

func TestParseIOPlatformUUIDIsLowercasedAndIgnoresOtherKeys(t *testing.T) {
	if got := parseIOPlatformUUID(sample(t, "ioreg.txt")); got != "0a1b2c3d-4e5f-6071-8293-a4b5c6d7e8f9" {
		t.Fatalf("got %q", got)
	}
	if got := parseIOPlatformUUID(`"IOPlatformSerialNumber" = "XXXXXXXXXX"`); got != "" {
		t.Fatalf("a serial must never be taken for the UUID, got %q", got)
	}
}

func TestParseLsofKeepsListenersAndSkipsUnboundAndConnectedSockets(t *testing.T) {
	ports := parseLsof(sample(t, "lsof.txt"))
	want := map[Port]bool{
		{Protocol: "tcp", Address: "0.0.0.0", Port: 49168, Process: "rapportd"}:             true,
		{Protocol: "tcp", Address: "[::]", Port: 49168, Process: "rapportd"}:                true,
		{Protocol: "udp", Address: "[::]", Port: 3722, Process: "rapportd"}:                 true,
		{Protocol: "udp", Address: "[::]", Port: 52621, Process: "replicatord"}:             true,
		{Protocol: "tcp", Address: "0.0.0.0", Port: 7000, Process: "ControlCenter"}:         true,
		{Protocol: "tcp", Address: "[::]", Port: 7000, Process: "ControlCenter"}:            true,
		{Protocol: "tcp", Address: "0.0.0.0", Port: 5000, Process: "ControlCenter"}:         true,
		{Protocol: "tcp", Address: "[::]", Port: 5000, Process: "ControlCenter"}:            true,
		{Protocol: "tcp", Address: "127.0.0.1", Port: 4170, Process: "node"}:                true,
		{Protocol: "tcp", Address: "127.0.0.1", Port: 9200, Process: "python3.14"}:          true,
		{Protocol: "tcp", Address: "127.0.0.1", Port: 55460, Process: "com.docker.backend"}: true,
		{Protocol: "tcp", Address: "127.0.0.1", Port: 2375, Process: "com.docker.backend"}:  true,
	}
	if len(ports) != len(want) {
		t.Fatalf("want %d ports, got %d: %+v", len(want), len(ports), ports)
	}
	for _, p := range ports {
		if !want[p] {
			t.Fatalf("unexpected port %+v", p)
		}
	}
}

func TestParseLsofHandlesIPv6LoopbackAndDuplicates(t *testing.T) {
	out := "p1\ncsshd\nf3\ntIPv6\nPTCP\nn[::1]:22\nf4\ntIPv6\nPTCP\nn[::1]:22\nf5\ntIPv4\nPTCP\nn*:notaport\n"
	ports := parseLsof(out)
	if len(ports) != 1 || ports[0].Address != "[::1]" || ports[0].Port != 22 || ports[0].Process != "sshd" {
		t.Fatalf("got %+v", ports)
	}
	raw, _ := json.Marshal(parseLsof(""))
	if string(raw) != "[]" {
		t.Fatalf("an empty report must be an empty array, got %s", raw)
	}
}

func TestParseLaunchctlListMapsStateLikeSystemd(t *testing.T) {
	services := parseLaunchctlList(sample(t, "launchctl.txt"))
	byName := map[string]Service{}
	for _, s := range services {
		byName[s.Name] = s
	}
	if len(services) != 9 || byName["PID"].Name != "" {
		t.Fatalf("header must be skipped and every row kept: %+v", services)
	}
	cases := map[string][2]string{
		"com.apple.Finder":                    {"active", "running"},
		"com.apple.SafariHistoryServiceAgent": {"inactive", "dead"},
		"local.example.backup":                {"failed", "exit 1"},
		"com.example.stopped":                 {"failed", "signal 15"},
		"com.apple.knowledgeconstructiond":    {"active", "running"},
	}
	for name, want := range cases {
		got := byName[name]
		if got.Active != want[0] || got.Sub != want[1] {
			t.Fatalf("%s: want %v, got %+v", name, want, got)
		}
	}
	if len(parseLaunchctlList("PID\tStatus\tLabel\nbroken line\n-\tx\tlabel\n")) != 0 {
		t.Fatal("malformed rows must be skipped")
	}
}

func TestParseUnifiedLogMapsEventsToTheAuthReport(t *testing.T) {
	report, err := parseUnifiedLog(sample(t, "log_show.json"))
	if err != nil {
		t.Fatal(err)
	}
	if report.Source != "unified_log" || report.Malformed != 1 || report.Truncated || len(report.Events) != 5 {
		t.Fatalf("got %+v", report)
	}
	want := time.Date(2026, 12, 20, 2, 32, 3, 802975000, time.UTC).UnixMicro()
	if report.Events[0].Timestamp != itoa64(want) || report.Events[0].Identifier != "authd" {
		t.Fatalf("first event wrong: %+v", report.Events[0])
	}
	cursors := map[string]bool{}
	for _, e := range report.Events {
		if e.Cursor == "" || len(e.Cursor) > 256 || cursors[e.Cursor] || e.PID <= 0 {
			t.Fatalf("each event needs a distinct bounded cursor and a pid: %+v", e)
		}
		cursors[e.Cursor] = true
	}
	ssh := report.Events[2]
	if ssh.Identifier != "sshd-session" || !strings.HasPrefix(ssh.Message, "Failed password for invalid user admin from 203.0.113.7") {
		t.Fatalf("sshd event wrong: %+v", ssh)
	}
	if !strings.Contains(report.Events[4].Message, "COMMAND=/usr/bin/true") || report.Events[4].Identifier != "sudo" {
		t.Fatalf("sudo event wrong: %+v", report.Events[4])
	}
}

func itoa64(v int64) string {
	raw, _ := json.Marshal(v)
	return string(raw)
}

func TestParseUnifiedLogRejectsNonArraysAndAcceptsEmptyOutput(t *testing.T) {
	if _, err := parseUnifiedLog("log: Could not open the log store"); err == nil {
		t.Fatal("unreadable log output must fail")
	}
	for _, out := range []string{"", "[]", "[\n\n]"} {
		report, err := parseUnifiedLog(out)
		if err != nil || len(report.Events) != 0 || report.Events == nil {
			t.Fatalf("%q: got %+v %v", out, report, err)
		}
	}
	event := `[{"eventType":"logEvent","timestamp":"2026-12-20 10:32:03.802975+0800","processImagePath":"/usr/bin/su","eventMessage":"x"}`
	for _, cut := range []string{"", ",", ", {", "}"} {
		report, err := parseUnifiedLog(event + cut)
		if err != nil || !report.Truncated || len(report.Events) != 1 {
			t.Fatalf("output cut off at %q must be reported truncated: %+v %v", cut, report, err)
		}
	}
	if report, err := parseUnifiedLog(event + "]"); err != nil || report.Truncated {
		t.Fatalf("a closed array is complete: %+v %v", report, err)
	}
}

func TestParseUnifiedLogKeepsTheNewestEventsWithinTheCap(t *testing.T) {
	var b strings.Builder
	b.WriteString("[")
	for i := 0; i < MaxAuthEvents+5; i++ {
		if i > 0 {
			b.WriteString(",")
		}
		entry, _ := json.Marshal(map[string]any{
			"eventType": "logEvent", "timestamp": "2026-12-20 10:32:03.802975+0800",
			"machTimestamp": i, "processID": 1, "threadID": 1,
			"processImagePath": "/usr/bin/sudo", "eventMessage": "m",
		})
		b.Write(entry)
	}
	b.WriteString("]")
	report, err := parseUnifiedLog(b.String())
	if err != nil || len(report.Events) != MaxAuthEvents || !report.Truncated {
		t.Fatalf("a capped report must be marked truncated: %d events truncated=%v %v", len(report.Events), report.Truncated, err)
	}
	if !strings.Contains(report.Events[len(report.Events)-1].Cursor, ":2004:") {
		t.Fatalf("the newest events must be kept: %s", report.Events[len(report.Events)-1].Cursor)
	}
}

func TestAuthWindowMinutesValidatesTheArgument(t *testing.T) {
	if w, err := authWindowMinutes(map[string]any{}); err != nil || w != 60 {
		t.Fatalf("default window wrong: %d %v", w, err)
	}
	if w, err := authWindowMinutes(map[string]any{"window_minutes": float64(1440)}); err != nil || w != 1440 {
		t.Fatalf("got %d %v", w, err)
	}
	for _, bad := range []any{float64(0), float64(1441), 1.5, "60", true} {
		if _, err := authWindowMinutes(map[string]any{"window_minutes": bad}); err == nil {
			t.Fatalf("%v must be rejected", bad)
		}
	}
}

func TestUnifiedLogPredicateCoversTheAuthenticationProcesses(t *testing.T) {
	for _, process := range []string{"sshd", "sshd-session", "sudo", "su", "authd", "loginwindow"} {
		if !strings.Contains(unifiedLogPredicate, `process == "`+process+`"`) {
			t.Fatalf("predicate misses %s", process)
		}
	}
}

func darwinTree(t *testing.T) (string, []string, []string) {
	t.Helper()
	root := t.TempDir()
	for _, dir := range []string{
		"brew/Cellar/openssl@3/3.5.9", "brew/Cellar/openssl@3/3.5.8", "brew/Cellar/brotli/1.2.1",
		"brew/Cellar/.hidden/1.0", "brew/Caskroom/stats/3.1.1", "brew/Caskroom/docker-desktop/4.83.0,234302",
		"brew/Caskroom/docker-desktop/.metadata",
	} {
		if err := os.MkdirAll(filepath.Join(root, dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	writeFile(t, filepath.Join(root, "brew/Cellar/README"), []byte("x"))
	site := filepath.Join(root, "site-packages")
	writeFile(t, filepath.Join(site, "altgraph-0.17.2.dist-info", "METADATA"), []byte(sample(t, "METADATA.altgraph")))
	writeFile(t, filepath.Join(site, "Requests_OAuthlib-2.0.0.dist-info", "RECORD"), []byte("x"))
	writeFile(t, filepath.Join(site, "six-1.15.0-py3.9.egg-info"), []byte("Metadata-Version: 1.1\nName: six\nVersion: 1.15.0\n"))
	writeFile(t, filepath.Join(site, "future-0.18.2-py3.9.egg-info", "PKG-INFO"), []byte("Name: future\nVersion: 0.18.2\n"))
	writeFile(t, filepath.Join(site, "broken.dist-info", "METADATA"), []byte("Summary: none\n"))
	writeFile(t, filepath.Join(site, "six.py"), []byte("x"))
	modules := filepath.Join(root, "node_modules")
	writeFile(t, filepath.Join(modules, "npm", "package.json"), []byte(sample(t, "package.npm.json")))
	writeFile(t, filepath.Join(modules, "@anthropic-ai", "claude-code", "package.json"), []byte(`{"name":"@anthropic-ai/claude-code","version":"2.1.0"}`))
	writeFile(t, filepath.Join(modules, ".bin", "package.json"), []byte(`{"name":"bin","version":"1"}`))
	writeFile(t, filepath.Join(modules, "corepack", "package.json"), []byte(`not json`))
	if err := os.MkdirAll(filepath.Join(modules, "empty"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(root, "Cellar", "pnpm", "9.1.0", "libexec", "package.json"), []byte(`{"name":"pnpm","version":"9.1.0"}`))
	if err := os.Symlink(filepath.Join(root, "Cellar", "pnpm", "9.1.0", "libexec"), filepath.Join(modules, "pnpm")); err != nil {
		t.Fatal(err)
	}
	return filepath.Join(root, "brew"), []string{site, site}, []string{modules, filepath.Join(root, "absent")}
}

func TestCollectDarwinPackagesReadsBrewPythonAndNpmFromDisk(t *testing.T) {
	brew, sites, modules := darwinTree(t)
	pkgs, err := collectDarwinPackages([]string{brew}, sites, modules)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, p := range pkgs {
		got[p.Source+" "+p.Name+" "+p.Version] = true
	}
	want := []string{
		"brew openssl@3 3.5.9", "brew openssl@3 3.5.8", "brew brotli 1.2.1", "brew stats 3.1.1",
		"brew docker-desktop 4.83.0,234302", "pypi altgraph 0.17.2", "pypi Requests_OAuthlib 2.0.0",
		"pypi six 1.15.0", "pypi future 0.18.2", "npm npm 10.8.2", "npm @anthropic-ai/claude-code 2.1.0", "npm pnpm 9.1.0",
	}
	if len(pkgs) != len(want) {
		t.Fatalf("want %d packages, got %d: %v", len(want), len(pkgs), got)
	}
	for _, w := range want {
		if !got[w] {
			t.Fatalf("missing %q in %v", w, got)
		}
	}
}

func TestCollectDarwinPackagesFailsWhenAnInventoryDirIsUnreadable(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads every directory")
	}
	brew, sites, modules := darwinTree(t)
	if err := os.Chmod(sites[0], 0); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(sites[0], 0o755)
	if _, err := collectDarwinPackages([]string{brew}, sites, modules); err == nil {
		t.Fatal("an unreadable site-packages dir must fail the whole result")
	}
}

func TestCollectDarwinPackagesFailsOverTheCap(t *testing.T) {
	brew, sites, modules := darwinTree(t)
	old := MaxDarwinPackages
	MaxDarwinPackages = 3
	defer func() { MaxDarwinPackages = old }()
	if _, err := collectDarwinPackages([]string{brew}, sites, modules); err == nil {
		t.Fatal("more packages than the cap must fail rather than report a partial inventory")
	}
}

func TestParsePythonMetadataStopsAtTheBody(t *testing.T) {
	name, version := parsePythonMetadata([]byte(sample(t, "METADATA.altgraph")))
	if name != "altgraph" || version != "0.17.2" {
		t.Fatalf("got %q %q", name, version)
	}
	if n, v := distNameVersion("nodash.dist-info"); n != "" || v != "" {
		t.Fatalf("got %q %q", n, v)
	}
}

func TestExpandRealDirsDropsSymlinkedDuplicates(t *testing.T) {
	root := t.TempDir()
	real := filepath.Join(root, "Versions", "3.9", "site-packages")
	if err := os.MkdirAll(real, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("3.9", filepath.Join(root, "Versions", "Current")); err != nil {
		t.Fatal(err)
	}
	dirs := expandRealDirs([]string{filepath.Join(root, "Versions", "*", "site-packages")})
	if len(dirs) != 1 {
		t.Fatalf("got %v", dirs)
	}
}

func TestBrewBinariesReportMachOUUIDs(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("needs a Mach-O executable")
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	src, err := os.Open(self)
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	prefix := t.TempDir()
	bin := filepath.Join(prefix, "Cellar", "brotli", "1.2.1", "bin", "brotli")
	writeFile(t, filepath.Join(prefix, "Cellar", "brotli", "1.2.1", "bin", "notes.txt"), []byte("plain text"))
	if err := os.MkdirAll(filepath.Dir(bin), 0o755); err != nil {
		t.Fatal(err)
	}
	dst, err := os.Create(bin)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(dst, src); err != nil {
		t.Fatal(err)
	}
	dst.Close()
	report := BinaryReport{Binaries: []Binary{}, Errors: []CollectError{}}
	inspectBinaries(&report, brewBinaries([]string{prefix}))
	if len(report.Binaries) != 1 {
		t.Fatalf("want only the Mach-O binary, got %+v", report.Binaries)
	}
	b := report.Binaries[0]
	if b.Path != bin || b.Package != "brotli" || b.Source != "package" || !regexp.MustCompile(`^[0-9a-f]{32}$`).MatchString(b.BuildID) {
		t.Fatalf("got %+v", b)
	}
}

func TestIsMachOMagic(t *testing.T) {
	for _, m := range []string{"\xcf\xfa\xed\xfe", "\xca\xfe\xba\xbe", "\xfe\xed\xfa\xce"} {
		if !isMachOMagic([]byte(m)) {
			t.Fatalf("%x must be Mach-O", m)
		}
	}
	if isMachOMagic([]byte("\x7fELF")) {
		t.Fatal("ELF is not Mach-O")
	}
}
