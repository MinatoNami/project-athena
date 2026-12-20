package collect

import (
	"encoding/json"
	"testing"
)

func TestParseTabularEmptyInventoryIsAnEmptyArray(t *testing.T) {
	pkgs, err := parseTabular("\n", "deb")
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(pkgs)
	if string(raw) != "[]" {
		t.Fatalf("want [], got %s", raw)
	}
}

func TestParseTabularRejectsADiscardedRow(t *testing.T) {
	if _, err := parseTabular("openssl\t3.0\tamd64\nbroken\n", "deb"); err == nil {
		t.Fatal("a malformed row must fail the whole result")
	}
}

func TestParseTabularKeepsTabBoundariesSoAMissingNameIsRejected(t *testing.T) {
	for _, out := range []string{"\t3.0\tamd64\n", "openssl\t\tamd64\n", " \t3.0\n", "a\t1\tx\textra\n"} {
		if _, err := parseTabular(out, "deb"); err == nil {
			t.Fatalf("row %q must fail the whole result", out)
		}
	}
}

func TestParseTabularRejectsADelimiterOnlyRow(t *testing.T) {
	for _, out := range []string{"\t\t\n", "\t\n", "\t\t", "openssl\t3.0\n\t\t\n"} {
		if _, err := parseTabular(out, "deb"); err == nil {
			t.Fatalf("row %q must fail the whole result", out)
		}
	}
}

func TestParseTabularSkipsBlankLinesWithoutDelimiters(t *testing.T) {
	pkgs, err := parseTabular("\n  \r\nopenssl\t3.0\n\n", "deb")
	if err != nil || len(pkgs) != 1 {
		t.Fatalf("got %v %v", pkgs, err)
	}
}

func TestParseTabularAcceptsAWindowsLineEndingAndAMissingArch(t *testing.T) {
	pkgs, err := parseTabular("openssl\t3.0\tamd64\r\nzlib\t1.2\n", "deb")
	if err != nil || len(pkgs) != 2 {
		t.Fatalf("got %v %v", pkgs, err)
	}
	if pkgs[0].Arch != "amd64" || pkgs[1].Name != "zlib" || pkgs[1].Arch != "" {
		t.Fatalf("unexpected rows %v", pkgs)
	}
}

func TestParseApkEmptyAndMalformed(t *testing.T) {
	pkgs, err := parseApk("")
	if err != nil || pkgs == nil || len(pkgs) != 0 {
		t.Fatalf("want empty non-nil slice, got %v %v", pkgs, err)
	}
	if _, err := parseApk("busybox-1.36.1-r5\nnodash\n"); err == nil {
		t.Fatal("a malformed row must fail the whole result")
	}
}
