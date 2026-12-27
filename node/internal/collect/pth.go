package collect

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

const (
	MaxPthFiles     = 512
	MaxPthFileBytes = 16 << 10
)

var SitePackagesPatterns = []string{
	"/usr/lib/python3/dist-packages",
	"/usr/lib/python3*/site-packages",
	"/usr/lib/python3*/dist-packages",
	"/usr/lib64/python3*/site-packages",
	"/usr/local/lib/python3*/site-packages",
	"/usr/local/lib/python3*/dist-packages",
	"/usr/local/lib64/python3*/site-packages",
	"/opt/*/lib/python3*/site-packages",
}

type PthFile struct {
	Path    string `json:"path"`
	SHA256  string `json:"sha256,omitempty"`
	Size    int64  `json:"size"`
	Content string `json:"content_b64,omitempty"`
	Unread  string `json:"unread,omitempty"`
}

type PthReport struct {
	SiteDirs  []string       `json:"site_dirs"`
	Files     []PthFile      `json:"files"`
	Errors    []CollectError `json:"errors"`
	Truncated bool           `json:"truncated"`
}

func PthFiles(map[string]any) (PthReport, error) {
	if isDarwin() {
		return scanSiteDirs(expandRealDirs(DarwinSitePackagesPatterns)), nil
	}
	return scanSiteDirs(expandPatterns(SitePackagesPatterns)), nil
}

func expandPatterns(patterns []string) []string {
	seen := map[string]bool{}
	dirs := []string{}
	for _, pattern := range patterns {
		matches, err := filepath.Glob(pattern)
		if err != nil {
			continue
		}
		for _, m := range matches {
			info, err := os.Lstat(m)
			if err != nil || !info.IsDir() || seen[m] {
				continue
			}
			seen[m] = true
			dirs = append(dirs, m)
		}
	}
	sort.Strings(dirs)
	return dirs
}

func scanSiteDirs(dirs []string) PthReport {
	report := PthReport{SiteDirs: dirs, Files: []PthFile{}, Errors: []CollectError{}}
	for _, dir := range dirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			report.Errors = append(report.Errors, CollectError{Path: dir, Reason: errorReason(err)})
			continue
		}
		for _, e := range entries {
			if !strings.HasSuffix(e.Name(), ".pth") {
				continue
			}
			if len(report.Files) >= MaxPthFiles {
				report.Truncated = true
				return report
			}
			report.Files = append(report.Files, readPth(filepath.Join(dir, e.Name())))
		}
	}
	return report
}

func readPth(path string) PthFile {
	out := PthFile{Path: path}
	info, err := os.Lstat(path)
	if err != nil {
		out.Unread = errorReason(err)
		return out
	}
	out.Size = info.Size()
	if !info.Mode().IsRegular() {
		out.Unread = "not a regular file"
		return out
	}
	data, err := readCapped(path, info, MaxPthFileBytes)
	if err != nil {
		out.Unread = errorReason(err)
		out.SHA256, _ = hashRegularFile(path, info)
		return out
	}
	out.SHA256 = sha256Hex(data)
	out.Content = base64.StdEncoding.EncodeToString(data)
	return out
}
