package collect

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o640); err != nil {
		t.Fatal(err)
	}
}

func digest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func entryByPath(entries []FileEntry, path string) (FileEntry, bool) {
	for _, e := range entries {
		if e.Path == path {
			return e, true
		}
	}
	return FileEntry{}, false
}

func TestFileIntegrityHashesFilesAndRecordsMetadata(t *testing.T) {
	root := t.TempDir()
	conf := filepath.Join(root, "etc", "ssh", "sshd_config")
	writeFile(t, conf, []byte("PermitRootLogin no\n"))
	if err := os.Symlink("/nonexistent-target", filepath.Join(root, "etc", "ssh", "link")); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(root, "etc", "absent")

	report, err := FileIntegrity(map[string]any{"paths": []any{filepath.Join(root, "etc"), missing}})
	if err != nil {
		t.Fatal(err)
	}
	if report.Truncated || len(report.Errors) != 0 {
		t.Fatalf("unexpected incomplete report %+v", report)
	}
	file, ok := entryByPath(report.Entries, conf)
	if !ok || file.Type != "file" || file.SHA256 != digest([]byte("PermitRootLogin no\n")) {
		t.Fatalf("file entry wrong: %+v", file)
	}
	if file.Mode != 0o640 || file.Size != 19 || file.MTime == "" || file.UID < 0 {
		t.Fatalf("metadata wrong: %+v", file)
	}
	link, ok := entryByPath(report.Entries, filepath.Join(root, "etc", "ssh", "link"))
	if !ok || link.Type != "symlink" || link.SHA256 != "" {
		t.Fatalf("a symlink must be recorded, not followed: %+v", link)
	}
	gone, ok := entryByPath(report.Entries, missing)
	if !ok || gone.Type != "missing" {
		t.Fatalf("a configured path that does not exist must be reported missing: %+v", gone)
	}
}

func TestUnixModeKeepsSpecialBitsInOctal(t *testing.T) {
	mode := fs.FileMode(0o755) | fs.ModeSetuid | fs.ModeSetgid | fs.ModeSticky | fs.ModeDir
	if got := unixMode(mode); got != 0o7755 {
		t.Fatalf("want 07755, got %o", got)
	}
}

func TestFileIntegrityRejectsPathsOutsideSystemScope(t *testing.T) {
	for _, path := range []string{
		"relative/path", "/", "/proc/self/environ", "/sys/kernel", "/dev/sda",
		"/home/alice/.ssh", "/root/.bashrc", "/run/user/1000", "/etc/../home/x", "/etc/",
	} {
		if _, err := FileIntegrity(map[string]any{"paths": []any{path}}); err == nil {
			t.Fatalf("path %q must be refused", path)
		}
	}
}

func TestFileIntegrityRejectsMalformedArguments(t *testing.T) {
	for _, args := range []map[string]any{
		{}, {"paths": "/etc"}, {"paths": []any{1}}, {"paths": []any{}},
	} {
		if _, err := FileIntegrity(args); err == nil {
			t.Fatalf("args %v must be refused", args)
		}
	}
	many := make([]any, MaxIntegrityRoots+1)
	for i := range many {
		many[i] = fmt.Sprintf("/etc/f%d", i)
	}
	if _, err := FileIntegrity(map[string]any{"paths": many}); err == nil {
		t.Fatal("too many roots must be refused")
	}
}

func TestFileIntegrityStopsAtTheEntryCap(t *testing.T) {
	root := t.TempDir()
	for i := 0; i < MaxIntegrityEntries+5; i++ {
		writeFile(t, filepath.Join(root, fmt.Sprintf("f%05d", i)), nil)
	}
	report := walkRoots([]string{root})
	if !report.Truncated || len(report.Entries) != MaxIntegrityEntries {
		t.Fatalf("want truncation at %d, got %d truncated=%v", MaxIntegrityEntries, len(report.Entries), report.Truncated)
	}
}

func TestPthFilesAreReadWithinCaps(t *testing.T) {
	site := t.TempDir()
	hook := []byte("import os; os.system('x')\n")
	writeFile(t, filepath.Join(site, "evil.pth"), hook)
	writeFile(t, filepath.Join(site, "big.pth"), bytes.Repeat([]byte("a"), MaxPthFileBytes+1))
	writeFile(t, filepath.Join(site, "notes.txt"), []byte("import nothing"))
	if err := os.Symlink(filepath.Join(site, "evil.pth"), filepath.Join(site, "linked.pth")); err != nil {
		t.Fatal(err)
	}

	report := scanSiteDirs([]string{site, filepath.Join(site, "absent")})
	if len(report.Files) != 3 {
		t.Fatalf("want three .pth files, got %+v", report.Files)
	}
	if len(report.Errors) != 1 {
		t.Fatalf("an unreadable site dir must be reported: %+v", report.Errors)
	}
	byName := map[string]PthFile{}
	for _, f := range report.Files {
		byName[filepath.Base(f.Path)] = f
	}
	content, _ := base64.StdEncoding.DecodeString(byName["evil.pth"].Content)
	if !bytes.Equal(content, hook) || byName["evil.pth"].SHA256 != digest(hook) {
		t.Fatalf("hook content not carried: %+v", byName["evil.pth"])
	}
	if big := byName["big.pth"]; big.Unread == "" || big.Content != "" || big.SHA256 == "" {
		t.Fatalf("an oversized file is hashed but its content is withheld: %+v", big)
	}
	if linked := byName["linked.pth"]; linked.Unread == "" {
		t.Fatalf("a symlinked .pth must not be followed: %+v", linked)
	}
}

func TestPthFilesStopAtTheFileCap(t *testing.T) {
	site := t.TempDir()
	for i := 0; i < MaxPthFiles+1; i++ {
		writeFile(t, filepath.Join(site, fmt.Sprintf("p%04d.pth", i)), []byte("/x\n"))
	}
	report := scanSiteDirs([]string{site})
	if !report.Truncated || len(report.Files) != MaxPthFiles {
		t.Fatalf("want truncation, got %d %v", len(report.Files), report.Truncated)
	}
}

func TestAgentConfigsReportServerNamesButNeverValues(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "managed-mcp.json"), []byte(`{
		"mcpServers": {"github": {"command": "gh-mcp", "env": {"GITHUB_TOKEN": "ghp_supersecretvalue"}},
		               "files": {"url": "https://user:hunter2@example.test"}},
		"mcp": {"servers": {"nested": {}}}
	}`))
	writeFile(t, filepath.Join(dir, "config.toml"), []byte(
		"model = \"x\"\n[mcp_servers.docs]\ncommand = \"d\"\n[mcp_servers.docs.env]\nAPI_KEY = \"sk-secret\"\n"+
			"[mcp_servers.\"quoted name\"]\nurl = \"u\"\n"))
	writeFile(t, filepath.Join(dir, "broken.json"), []byte("{not json"))
	writeFile(t, filepath.Join(dir, "huge.json"), bytes.Repeat([]byte(" "), MaxAgentConfigBytes+1))
	writeFile(t, filepath.Join(dir, "readme.md"), []byte("ignored"))

	report := scanAgentConfigDirs([]string{dir, filepath.Join(dir, "absent")})
	if len(report.Errors) != 0 || len(report.Configs) != 4 {
		t.Fatalf("unexpected report %+v", report)
	}
	byName := map[string]AgentConfig{}
	for _, c := range report.Configs {
		byName[filepath.Base(c.Path)] = c
	}
	if got := strings.Join(byName["managed-mcp.json"].ServerNames, ","); got != "files,github,nested" {
		t.Fatalf("json server names: %q", got)
	}
	if got := strings.Join(byName["config.toml"].ServerNames, ","); got != "docs,quoted name" {
		t.Fatalf("toml server names: %q", got)
	}
	if byName["broken.json"].ParseError == "" || byName["broken.json"].SHA256 == "" {
		t.Fatalf("broken json must be hashed and flagged: %+v", byName["broken.json"])
	}
	if byName["huge.json"].Unread == "" {
		t.Fatalf("an oversized config must be marked unread: %+v", byName["huge.json"])
	}
	raw, _ := json.Marshal(report)
	for _, secret := range []string{"ghp_supersecretvalue", "hunter2", "sk-secret", "gh-mcp", "GITHUB_TOKEN"} {
		if strings.Contains(string(raw), secret) {
			t.Fatalf("report leaks %q: %s", secret, raw)
		}
	}
}

func TestATomlServerHeaderThatCannotBeReadIsAParseError(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "ok.toml"), []byte(
		"[mcp_servers]\n[mcp_servers.docs]\ncommand = \"d\"\n[mcp_servers.docs.env]\nK = \"v\"\n[mcp_servers_other]\n"))
	for name, body := range map[string]string{
		"unclosed.toml":  "[mcp_servers.docs\ncommand = \"d\"\n",
		"badname.toml":   "[mcp_servers.do cs]\ncommand = \"d\"\n",
		"emptyname.toml": "[mcp_servers.]\n",
	} {
		writeFile(t, filepath.Join(dir, name), []byte(body))
	}
	report := scanAgentConfigDirs([]string{dir})
	byName := map[string]AgentConfig{}
	for _, c := range report.Configs {
		byName[filepath.Base(c.Path)] = c
	}
	if c := byName["ok.toml"]; c.ParseError != "" || strings.Join(c.ServerNames, ",") != "docs" {
		t.Fatalf("a readable config must not be flagged: %+v", c)
	}
	for _, name := range []string{"unclosed.toml", "badname.toml", "emptyname.toml"} {
		if byName[name].ParseError == "" {
			t.Fatalf("%s must be flagged as unreadable: %+v", name, byName[name])
		}
	}
}

func TestTomlServerNamesDecodeQuotedParentAndKeys(t *testing.T) {
	names, err := tomlServerNames([]byte(
		"[\"mcp_servers\".docs]\n[ 'mcp_servers' . \"quoted name\" ]\n[mcp_servers.\"a.b\".env]\n" +
			"[[mcp_servers.arr]]\n[mcp_servers.tail] # note\n[\"mcp_servers\"]\n[other.docs]\n"))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(names, ","); got != "docs,quoted name,a.b,arr,tail" {
		t.Fatalf("unexpected names: %s", got)
	}
	if _, err := tomlServerNames([]byte("[\"mcp_servers\".docs\n")); err == nil {
		t.Fatal("an unclosed quoted-parent header must be an error")
	}
}

func TestTomlServerNamesInDottedKeysAndInlineTablesAreRead(t *testing.T) {
	for body, want := range map[string]string{
		"mcp_servers.docs.command = \"d\"\n":                                    "docs",
		"[mcp_servers]\ndocs.command = \"d\"\nfiles = { url = \"u\" }\n":        "docs,files",
		"mcp_servers = { docs = { command = \"d\" }, \"a b\" = {} }\n":          "docs,a b",
		"mcp_servers = {\n  docs = {}, # note\n}\n":                             "docs",
		"[mcp_servers.docs]\r\nargs = [\"a\", 'b',\r\n  { k = 1 }]\r\n":         "docs",
		"\ufeff[mcp_servers.docs]\n":                                            "docs",
		"note = \"\"\"\n[mcp_servers.fake]\n\\\"\"\"\"\"\n[mcp_servers.real]\n": "real",
		"note = '''\n[mcp_servers.fake\n'''\n[mcp_servers.real]\n":              "real",
		"a = 1979-05-27 07:32:00Z\nb = -1_000.5e+3 # x\nc = [true, inf]\n":      "",
		"[other]\nmcp_servers.docs = {}\nx = [{ mcp_servers = 1 }]\n":           "",
		"": "",
	} {
		names, err := tomlServerNames([]byte(body))
		if err != nil {
			t.Errorf("%q: %v", body, err)
		}
		if got := strings.Join(names, ","); got != want {
			t.Errorf("%q: want %q, got %q", body, want, got)
		}
	}
}

func TestADamagedTomlDocumentIsAnErrorWhereverTheDamageIs(t *testing.T) {
	for _, body := range []string{
		"[mcp_servers.docs]\ncommand = \"d\n[mcp_servers.files]\n",
		"[mcp_servers.docs]\ncommand = \"\"\"d\n[mcp_servers.files]\n",
		"[mcp_servers.docs]\ncommand = d\n",
		"[mcp_servers.docs]\ncommand =\n",
		"[mcp_servers.docs]\ncommand\n",
		"[mcp_servers.docs]\nargs = [\"a\"\n[mcp_servers.files]\n",
		"[mcp_servers.docs] trailing\n",
		"[mcp_servers.docs]\nk = \"v\" x\n",
		"mcp_servers.docs = { command = \"d\"\n",
		"mcp_servers = \"docs\"\n",
		"mcpservers.docs]\n",
		"[[mcp_servers.docs]\n",
		"[broken\n",
		"k = \"\xff\"\n",
		"a = " + strings.Repeat("[", 100000),
	} {
		if names, err := tomlServerNames([]byte(body)); err == nil {
			t.Errorf("%.60q must be an error, got %v", body, names)
		}
	}
}

func TestAJsonServerTableOfTheWrongTypeIsAnError(t *testing.T) {
	for _, body := range []string{`{"mcpServers": []}`, `{"mcpServers": "x"}`, `{"mcp": {"servers": 1}}`} {
		if _, err := jsonServerNames([]byte(body)); err == nil {
			t.Errorf("%s must be an error", body)
		}
	}
	for _, body := range []string{`{}`, `{"mcpServers": null}`, `{"mcpServers": {}}`, `{"servers": ["a"], "mcp": true}`} {
		if names, err := jsonServerNames([]byte(body)); err != nil || len(names) != 0 {
			t.Errorf("%s: want no names, got %v %v", body, names, err)
		}
	}
}

func TestServerNamesAreCappedAndSanitised(t *testing.T) {
	names := []string{strings.Repeat("é", 100), "\xff\xfebad", ""}
	for i := 0; i < MaxServerNames+10; i++ {
		names = append(names, fmt.Sprintf("s%03d", i))
	}
	out, capped := capNames(names)
	if !capped || len(out) != MaxServerNames {
		t.Fatalf("want %d names capped, got %d %v", MaxServerNames, len(out), capped)
	}
	long, _ := capNames([]string{strings.Repeat("é", 100)})
	if len(long[0]) > MaxServerNameBytes || !strings.HasPrefix(long[0], "é") {
		t.Fatalf("long name not truncated on a rune boundary: %q", long[0])
	}
	bad, _ := capNames([]string{"\xff\xfebad"})
	if bad[0] != "?bad" {
		t.Fatalf("invalid UTF-8 not replaced: %q", bad[0])
	}
}

func gnuNote(order binary.ByteOrder, id []byte) []byte {
	var b bytes.Buffer
	_ = binary.Write(&b, order, uint32(4))
	_ = binary.Write(&b, order, uint32(len(id)))
	_ = binary.Write(&b, order, uint32(gnuBuildIDType))
	b.WriteString("GNU\x00")
	b.Write(id)
	for b.Len()%4 != 0 {
		b.WriteByte(0)
	}
	return b.Bytes()
}

func minimalELF(note []byte) []byte {
	le := binary.LittleEndian
	shstrtab := []byte("\x00.note.gnu.build-id\x00.shstrtab\x00")
	noteOff := uint64(64)
	strOff := noteOff + uint64(len(note))
	shOff := (strOff + uint64(len(shstrtab)) + 7) &^ 7

	var b bytes.Buffer
	b.Write([]byte{0x7f, 'E', 'L', 'F', 2, 1, 1, 0})
	b.Write(make([]byte, 8))
	_ = binary.Write(&b, le, uint16(2))
	_ = binary.Write(&b, le, uint16(62))
	_ = binary.Write(&b, le, uint32(1))
	_ = binary.Write(&b, le, uint64(0))
	_ = binary.Write(&b, le, uint64(0))
	_ = binary.Write(&b, le, shOff)
	_ = binary.Write(&b, le, uint32(0))
	_ = binary.Write(&b, le, uint16(64))
	_ = binary.Write(&b, le, uint16(56))
	_ = binary.Write(&b, le, uint16(0))
	_ = binary.Write(&b, le, uint16(64))
	_ = binary.Write(&b, le, uint16(3))
	_ = binary.Write(&b, le, uint16(2))
	b.Write(note)
	b.Write(shstrtab)
	for uint64(b.Len()) < shOff {
		b.WriteByte(0)
	}
	section := func(name, kind uint32, off, size uint64) {
		_ = binary.Write(&b, le, name)
		_ = binary.Write(&b, le, kind)
		_ = binary.Write(&b, le, uint64(0))
		_ = binary.Write(&b, le, uint64(0))
		_ = binary.Write(&b, le, off)
		_ = binary.Write(&b, le, size)
		_ = binary.Write(&b, le, uint32(0))
		_ = binary.Write(&b, le, uint32(0))
		_ = binary.Write(&b, le, uint64(4))
		_ = binary.Write(&b, le, uint64(0))
	}
	section(0, 0, 0, 0)
	section(1, 7, noteOff, uint64(len(note)))
	section(20, 3, strOff, uint64(len(shstrtab)))
	return b.Bytes()
}

func TestBuildIDIsReadFromAnELFNote(t *testing.T) {
	id := []byte{0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03, 0x04}
	dir := t.TempDir()
	elfPath := filepath.Join(dir, "usr", "bin", "tool")
	writeFile(t, elfPath, minimalELF(gnuNote(binary.LittleEndian, id)))
	scriptPath := filepath.Join(dir, "usr", "bin", "script")
	writeFile(t, scriptPath, []byte("#!/usr/bin/env python3\n"))

	report := BinaryReport{Binaries: []Binary{}, Errors: []CollectError{}}
	inspectBinaries(&report, []candidate{
		{path: elfPath, source: "package", pkg: "tool"},
		{path: scriptPath, source: "package", pkg: "tool"},
		{path: elfPath, source: "process"},
		{path: filepath.Join(dir, "absent"), source: "process"},
	})
	if len(report.Binaries) != 1 || len(report.Errors) != 0 {
		t.Fatalf("want one ELF binary, got %+v", report)
	}
	got := report.Binaries[0]
	if got.BuildID != "deadbeef01020304" || got.Package != "tool" || got.Source != "package" {
		t.Fatalf("unexpected binary %+v", got)
	}
}

func TestBuildIDNotesRejectOversizedOrForeignNotes(t *testing.T) {
	le := binary.LittleEndian
	if id := buildIDFromNotes(bytes.NewReader([]byte{1, 2, 3}), le); id != "" {
		t.Fatalf("short note parsed as %q", id)
	}
	var bogus bytes.Buffer
	_ = binary.Write(&bogus, le, uint32(4))
	_ = binary.Write(&bogus, le, uint32(1<<30))
	_ = binary.Write(&bogus, le, uint32(gnuBuildIDType))
	bogus.WriteString("GNU\x00")
	if id := buildIDFromNotes(&bogus, le); id != "" {
		t.Fatalf("oversized descriptor parsed as %q", id)
	}
	other := append(gnuNote(le, []byte{9, 9, 9, 9}), gnuNote(le, []byte{1, 2, 3, 4})...)
	copy(other[8:12], []byte{1, 0, 0, 0})
	if id := buildIDFromNotes(bytes.NewReader(other), le); id != "01020304" {
		t.Fatalf("want the second, GNU build-id note, got %q", id)
	}
}

func TestPackageFileListsYieldOnlyBinaryPaths(t *testing.T) {
	info := t.TempDir()
	writeFile(t, filepath.Join(info, "openssh-server.list"), []byte("/.\n/usr\n/usr/sbin/sshd\n/etc/ssh/sshd_config\n"))
	writeFile(t, filepath.Join(info, "libc-bin:amd64.list"), []byte("/usr/bin/ldd\n/usr/bin/\n"))
	found, ok := dpkgBinaries(info)
	if !ok || len(found) != 2 {
		t.Fatalf("dpkg candidates: %+v", found)
	}
	if found[0].pkg != "libc-bin" || found[1].path != "/usr/sbin/sshd" || found[1].pkg != "openssh-server" {
		t.Fatalf("dpkg candidates: %+v", found)
	}
	if _, ok := dpkgBinaries(filepath.Join(info, "absent")); ok {
		t.Fatal("a missing dpkg database must not count as a source")
	}

	apk := parseApkInstalled(strings.NewReader("P:busybox\nF:bin\nR:busybox\nF:etc\nR:passwd\n\nP:curl\nF:usr/bin\nR:curl\n"))
	if len(apk) != 2 || apk[0].path != "/bin/busybox" || apk[1].pkg != "curl" || apk[1].path != "/usr/bin/curl" {
		t.Fatalf("apk candidates: %+v", apk)
	}

	rpm := parseRpmFiles("bash\t/usr/bin/bash\nbash\t/usr/share/doc/bash\nbroken\n")
	if len(rpm) != 1 || rpm[0].pkg != "bash" {
		t.Fatalf("rpm candidates: %+v", rpm)
	}
}

func TestProcessBinariesReadExeLinksOnly(t *testing.T) {
	proc := t.TempDir()
	if err := os.MkdirAll(filepath.Join(proc, "42"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/usr/sbin/sshd", filepath.Join(proc, "42", "exe")); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(proc, "43"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/tmp/gone (deleted)", filepath.Join(proc, "43", "exe")); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(proc, "self"), 0o755); err != nil {
		t.Fatal(err)
	}
	found, ok := processBinaries(proc)
	if !ok || len(found) != 1 || found[0].path != "/usr/sbin/sshd" || found[0].source != "process" {
		t.Fatalf("process candidates: %+v", found)
	}
}

func TestJournalParsingKeepsBoundedFields(t *testing.T) {
	long := strings.Repeat("x", MaxAuthMessageBytes+100)
	out := strings.Join([]string{
		`{"__CURSOR":"s=1;i=1","__REALTIME_TIMESTAMP":"1766300000000000","SYSLOG_IDENTIFIER":"sshd","_PID":"811","MESSAGE":"Failed password for root from 203.0.113.9 port 2222 ssh2"}`,
		`{"__CURSOR":"s=1;i=2","__REALTIME_TIMESTAMP":"1766300000000001","SYSLOG_IDENTIFIER":"sudo","MESSAGE":"` + long + `"}`,
		`{"__CURSOR":"s=1;i=3","__REALTIME_TIMESTAMP":"not-a-number","MESSAGE":"x"}`,
		`{"MESSAGE":"no cursor"}`,
		`not json`,
		`{"__CURSOR":"s=1;i=4","__REALTIME_TIMESTAMP":"1766300000000002","MESSAGE":[104,105]}`,
		``,
	}, "\n")
	report := parseJournal(out)
	if len(report.Events) != 3 || report.Malformed != 3 || report.Truncated {
		t.Fatalf("unexpected report %+v", report)
	}
	first := report.Events[0]
	if first.Identifier != "sshd" || first.PID != 811 || first.Cursor != "s=1;i=1" {
		t.Fatalf("unexpected event %+v", first)
	}
	if len(report.Events[1].Message) != MaxAuthMessageBytes {
		t.Fatalf("message not capped: %d", len(report.Events[1].Message))
	}
	if report.Events[2].Message != "" {
		t.Fatalf("a binary message is not decoded: %q", report.Events[2].Message)
	}
}

func TestJournalParsingStopsAtTheEventCap(t *testing.T) {
	var b strings.Builder
	for i := 0; i < MaxAuthEvents+3; i++ {
		fmt.Fprintf(&b, `{"__CURSOR":"c%d","__REALTIME_TIMESTAMP":"%d","MESSAGE":"m"}`+"\n", i, 1766300000000000+i)
	}
	report := parseJournal(b.String())
	if !report.Truncated || len(report.Events) != MaxAuthEvents {
		t.Fatalf("want truncation at %d, got %d", MaxAuthEvents, len(report.Events))
	}
}
