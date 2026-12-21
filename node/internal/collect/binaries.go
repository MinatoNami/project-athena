package collect

import (
	"bufio"
	"debug/elf"
	"encoding/binary"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
)

const (
	MaxBinaries      = 4096
	maxNoteBytes     = 1 << 16
	gnuBuildIDType   = 3
	maxPackageDBSize = 64 << 20
)

var binaryDirs = []string{
	"/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/",
	"/usr/local/bin/", "/usr/local/sbin/", "/usr/libexec/",
}

type Binary struct {
	Path    string `json:"path"`
	BuildID string `json:"build_id,omitempty"`
	Size    int64  `json:"size"`
	Source  string `json:"source"`
	Package string `json:"package,omitempty"`
}

type BinaryReport struct {
	Sources   []string       `json:"sources"`
	Binaries  []Binary       `json:"binaries"`
	Errors    []CollectError `json:"errors"`
	Truncated bool           `json:"truncated"`
}

type candidate struct {
	path   string
	source string
	pkg    string
}

func Binaries(map[string]any) (BinaryReport, error) {
	report := BinaryReport{Sources: []string{}, Binaries: []Binary{}, Errors: []CollectError{}}
	var candidates []candidate
	if found, source, ok := packageBinaries(); ok {
		report.Sources = append(report.Sources, source)
		candidates = append(candidates, found...)
	}
	if found, ok := processBinaries("/proc"); ok {
		report.Sources = append(report.Sources, "process")
		candidates = append(candidates, found...)
	}
	inspectBinaries(&report, candidates)
	return report, nil
}

func isBinaryPath(path string) bool {
	for _, dir := range binaryDirs {
		if strings.HasPrefix(path, dir) && len(path) > len(dir) {
			return true
		}
	}
	return false
}

func packageBinaries() ([]candidate, string, bool) {
	if isDarwin() {
		return brewBinaries(homebrewPrefixes), "brew", true
	}
	if found, ok := dpkgBinaries("/var/lib/dpkg/info"); ok {
		return found, "dpkg", true
	}
	if found, ok := apkBinaries("/lib/apk/db/installed"); ok {
		return found, "apk", true
	}
	if out, err := run("rpm", "-qa", "--qf", "[%{NAME}\t%{FILENAMES}\n]"); err == nil {
		return parseRpmFiles(out), "rpm", true
	}
	return nil, "", false
}

func dpkgBinaries(infoDir string) ([]candidate, bool) {
	lists, err := filepath.Glob(filepath.Join(infoDir, "*.list"))
	if err != nil || len(lists) == 0 {
		return nil, false
	}
	sort.Strings(lists)
	var out []candidate
	for _, list := range lists {
		pkg := strings.TrimSuffix(filepath.Base(list), ".list")
		if i := strings.IndexByte(pkg, ':'); i > 0 {
			pkg = pkg[:i]
		}
		f, err := os.Open(list)
		if err != nil {
			continue
		}
		s := bufio.NewScanner(io.LimitReader(f, maxPackageDBSize))
		for s.Scan() {
			if path := strings.TrimSpace(s.Text()); isBinaryPath(path) {
				out = append(out, candidate{path: path, source: "package", pkg: pkg})
			}
		}
		f.Close()
	}
	return out, true
}

func apkBinaries(db string) ([]candidate, bool) {
	f, err := os.Open(db)
	if err != nil {
		return nil, false
	}
	defer f.Close()
	return parseApkInstalled(io.LimitReader(f, maxPackageDBSize)), true
}

func parseApkInstalled(r io.Reader) []candidate {
	var out []candidate
	pkg, dir := "", ""
	s := bufio.NewScanner(r)
	for s.Scan() {
		line := s.Text()
		switch {
		case line == "":
			pkg, dir = "", ""
		case strings.HasPrefix(line, "P:"):
			pkg = line[2:]
		case strings.HasPrefix(line, "F:"):
			dir = line[2:]
		case strings.HasPrefix(line, "R:"):
			path := "/" + strings.TrimPrefix(filepath.Join(dir, line[2:]), "/")
			if isBinaryPath(path) {
				out = append(out, candidate{path: path, source: "package", pkg: pkg})
			}
		}
	}
	return out
}

func parseRpmFiles(out string) []candidate {
	var found []candidate
	for _, line := range strings.Split(out, "\n") {
		fields := strings.SplitN(strings.TrimRight(line, "\r"), "\t", 2)
		if len(fields) == 2 && isBinaryPath(fields[1]) {
			found = append(found, candidate{path: fields[1], source: "package", pkg: fields[0]})
		}
	}
	return found
}

func processBinaries(procRoot string) ([]candidate, bool) {
	entries, err := os.ReadDir(procRoot)
	if err != nil {
		return nil, false
	}
	var out []candidate
	for _, e := range entries {
		if _, err := strconv.Atoi(e.Name()); err != nil {
			continue
		}
		target, err := os.Readlink(filepath.Join(procRoot, e.Name(), "exe"))
		if err != nil || !filepath.IsAbs(target) || strings.HasSuffix(target, " (deleted)") {
			continue
		}
		out = append(out, candidate{path: target, source: "process"})
	}
	return out, true
}

type fileKey struct{ dev, ino uint64 }

func inspectBinaries(report *BinaryReport, candidates []candidate) {
	seenPath := map[string]bool{}
	seenFile := map[fileKey]bool{}
	for _, c := range candidates {
		if seenPath[c.path] {
			continue
		}
		seenPath[c.path] = true
		info, err := os.Lstat(c.path)
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		if st, ok := info.Sys().(*syscall.Stat_t); ok {
			key := fileKey{uint64(st.Dev), uint64(st.Ino)}
			if seenFile[key] {
				continue
			}
			seenFile[key] = true
		}
		if len(report.Binaries) >= MaxBinaries {
			report.Truncated = true
			return
		}
		buildID, isExecutable, err := executableBuildID(c.path, info)
		if err != nil {
			if len(report.Errors) < MaxReportedErrors {
				report.Errors = append(report.Errors, CollectError{Path: c.path, Reason: errorReason(err)})
			} else {
				report.Truncated = true
			}
			continue
		}
		if !isExecutable {
			continue
		}
		report.Binaries = append(report.Binaries, Binary{
			Path: c.path, BuildID: buildID, Size: info.Size(), Source: c.source, Package: c.pkg,
		})
	}
}

func executableBuildID(path string, info os.FileInfo) (string, bool, error) {
	f, err := openRegular(path, info)
	if err != nil {
		return "", false, err
	}
	defer f.Close()
	magic := make([]byte, 4)
	if _, err := io.ReadFull(f, magic); err != nil {
		return "", false, nil
	}
	if isMachOMagic(magic) {
		id, ok := machoBuildID(f)
		return id, ok, nil
	}
	if string(magic) != elf.ELFMAG {
		return "", false, nil
	}
	ef, err := elf.NewFile(f)
	if err != nil {
		return "", true, nil
	}
	defer ef.Close()
	if sec := ef.Section(".note.gnu.build-id"); sec != nil && sec.Type == elf.SHT_NOTE {
		if id := buildIDFromNotes(io.NewSectionReader(sec, 0, maxNoteBytes), ef.ByteOrder); id != "" {
			return id, true, nil
		}
	}
	for _, prog := range ef.Progs {
		if prog.Type != elf.PT_NOTE {
			continue
		}
		if id := buildIDFromNotes(io.NewSectionReader(prog, 0, maxNoteBytes), ef.ByteOrder); id != "" {
			return id, true, nil
		}
	}
	return "", true, nil
}

func buildIDFromNotes(r io.Reader, order binary.ByteOrder) string {
	data, err := io.ReadAll(io.LimitReader(r, maxNoteBytes))
	if err != nil && len(data) == 0 {
		return ""
	}
	for len(data) >= 12 {
		namesz := order.Uint32(data[0:4])
		descsz := order.Uint32(data[4:8])
		noteType := order.Uint32(data[8:12])
		nameEnd := 12 + align4(namesz)
		descEnd := nameEnd + align4(descsz)
		if namesz > maxNoteBytes || descsz > maxNoteBytes || descEnd > uint64(len(data)) {
			return ""
		}
		name := strings.TrimRight(string(data[12:12+uint64(namesz)]), "\x00")
		if noteType == gnuBuildIDType && name == "GNU" && descsz > 0 && descsz <= 64 {
			return hex.EncodeToString(data[nameEnd : nameEnd+uint64(descsz)])
		}
		data = data[descEnd:]
	}
	return ""
}

func align4(n uint32) uint64 {
	return (uint64(n) + 3) &^ 3
}
