package collect

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"
)

const (
	MaxIntegrityRoots   = 256
	MaxIntegrityEntries = 4096
	MaxIntegrityDepth   = 8
	MaxHashBytes        = 256 << 20
	MaxReportedErrors   = 64
)

var forbiddenRoots = []string{"/proc", "/sys", "/dev", "/home", "/root", "/run/user"}

type FileEntry struct {
	Path      string `json:"path"`
	Type      string `json:"type"`
	SHA256    string `json:"sha256,omitempty"`
	Size      int64  `json:"size"`
	Mode      uint32 `json:"mode"`
	UID       int64  `json:"uid"`
	GID       int64  `json:"gid"`
	MTime     string `json:"mtime,omitempty"`
	HashError string `json:"hash_error,omitempty"`
}

type CollectError struct {
	Path   string `json:"path"`
	Reason string `json:"reason"`
}

type IntegrityReport struct {
	Roots     []string       `json:"roots"`
	Entries   []FileEntry    `json:"entries"`
	Errors    []CollectError `json:"errors"`
	Truncated bool           `json:"truncated"`
}

func (r *IntegrityReport) fail(path string, err error) {
	if len(r.Errors) >= MaxReportedErrors {
		r.Truncated = true
		return
	}
	r.Errors = append(r.Errors, CollectError{Path: path, Reason: errorReason(err)})
}

func errorReason(err error) string {
	switch {
	case errors.Is(err, fs.ErrPermission):
		return "permission denied"
	case errors.Is(err, fs.ErrNotExist):
		return "not found"
	}
	reason := err.Error()
	if len(reason) > 200 {
		reason = reason[:200]
	}
	return reason
}

func ValidSystemPath(path string) error {
	if path == "" || !filepath.IsAbs(path) {
		return fmt.Errorf("path %q is not absolute", path)
	}
	if filepath.Clean(path) != path {
		return fmt.Errorf("path %q is not in canonical form", path)
	}
	if strings.ContainsRune(path, 0) {
		return fmt.Errorf("path contains a NUL byte")
	}
	for _, root := range forbiddenRoots {
		if path == root || strings.HasPrefix(path, root+"/") {
			return fmt.Errorf("path %q is outside the collectable system paths", path)
		}
	}
	if path == "/" {
		return fmt.Errorf("the filesystem root is too broad to watch")
	}
	return nil
}

func stringList(args map[string]any, key string) ([]string, error) {
	raw, ok := args[key]
	if !ok || raw == nil {
		return nil, fmt.Errorf("argument %q is required", key)
	}
	items, ok := raw.([]any)
	if !ok {
		return nil, fmt.Errorf("argument %q must be a list of strings", key)
	}
	out := make([]string, 0, len(items))
	for _, item := range items {
		s, ok := item.(string)
		if !ok {
			return nil, fmt.Errorf("argument %q must be a list of strings", key)
		}
		out = append(out, s)
	}
	return out, nil
}

func FileIntegrity(args map[string]any) (IntegrityReport, error) {
	roots, err := stringList(args, "paths")
	if err != nil {
		return IntegrityReport{}, err
	}
	if len(roots) == 0 {
		return IntegrityReport{}, fmt.Errorf("no paths configured for file integrity")
	}
	if len(roots) > MaxIntegrityRoots {
		return IntegrityReport{}, fmt.Errorf("%d paths requested, at most %d allowed", len(roots), MaxIntegrityRoots)
	}
	for _, root := range roots {
		if err := ValidSystemPath(root); err != nil {
			return IntegrityReport{}, err
		}
	}
	sort.Strings(roots)
	return walkRoots(roots), nil
}

func walkRoots(roots []string) IntegrityReport {
	report := IntegrityReport{Roots: roots, Entries: []FileEntry{}, Errors: []CollectError{}}
	seen := map[string]bool{}
	for _, root := range roots {
		if report.Truncated {
			break
		}
		walkPath(&report, seen, root, 0)
	}
	return report
}

func walkPath(report *IntegrityReport, seen map[string]bool, path string, depth int) {
	if seen[path] {
		return
	}
	if len(report.Entries) >= MaxIntegrityEntries {
		report.Truncated = true
		return
	}
	seen[path] = true
	info, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		report.Entries = append(report.Entries, FileEntry{Path: path, Type: "missing"})
		return
	}
	if err != nil {
		report.fail(path, err)
		return
	}
	entry := describe(path, info)
	if entry.Type == "file" {
		entry.SHA256, entry.HashError = hashRegularFile(path, info)
	}
	report.Entries = append(report.Entries, entry)
	if entry.Type != "dir" {
		return
	}
	if depth >= MaxIntegrityDepth {
		report.fail(path, fmt.Errorf("directory deeper than %d levels not walked", MaxIntegrityDepth))
		return
	}
	children, err := os.ReadDir(path)
	if err != nil {
		report.fail(path, err)
		return
	}
	for _, child := range children {
		if report.Truncated {
			return
		}
		walkPath(report, seen, filepath.Join(path, child.Name()), depth+1)
	}
}

func describe(path string, info fs.FileInfo) FileEntry {
	entry := FileEntry{
		Path:  path,
		Type:  fileType(info.Mode()),
		Size:  info.Size(),
		Mode:  unixMode(info.Mode()),
		MTime: info.ModTime().UTC().Format(time.RFC3339Nano),
		UID:   -1,
		GID:   -1,
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		entry.UID = int64(st.Uid)
		entry.GID = int64(st.Gid)
	}
	return entry
}

func unixMode(mode fs.FileMode) uint32 {
	bits := uint32(mode.Perm())
	if mode&fs.ModeSetuid != 0 {
		bits |= 0o4000
	}
	if mode&fs.ModeSetgid != 0 {
		bits |= 0o2000
	}
	if mode&fs.ModeSticky != 0 {
		bits |= 0o1000
	}
	return bits
}

func fileType(mode fs.FileMode) string {
	switch {
	case mode.IsRegular():
		return "file"
	case mode.IsDir():
		return "dir"
	case mode&fs.ModeSymlink != 0:
		return "symlink"
	}
	return "other"
}

func openRegular(path string, before fs.FileInfo) (*os.File, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	after, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	if !after.Mode().IsRegular() || !os.SameFile(before, after) {
		f.Close()
		return nil, fmt.Errorf("file changed while it was being read")
	}
	return f, nil
}

func hashRegularFile(path string, info fs.FileInfo) (string, string) {
	if info.Size() > MaxHashBytes {
		return "", fmt.Sprintf("larger than %d bytes, not hashed", MaxHashBytes)
	}
	f, err := openRegular(path, info)
	if err != nil {
		return "", errorReason(err)
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, MaxHashBytes+1))
	if err != nil {
		return "", errorReason(err)
	}
	if n > MaxHashBytes {
		return "", fmt.Sprintf("larger than %d bytes, not hashed", MaxHashBytes)
	}
	return hex.EncodeToString(h.Sum(nil)), ""
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func readCapped(path string, info fs.FileInfo, limit int64) ([]byte, error) {
	if info.Size() > limit {
		return nil, fmt.Errorf("larger than %d bytes", limit)
	}
	f, err := openRegular(path, info)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("larger than %d bytes", limit)
	}
	return data, nil
}
