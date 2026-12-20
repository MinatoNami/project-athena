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

func TestParseApkEmptyAndMalformed(t *testing.T) {
	pkgs, err := parseApk("")
	if err != nil || pkgs == nil || len(pkgs) != 0 {
		t.Fatalf("want empty non-nil slice, got %v %v", pkgs, err)
	}
	if _, err := parseApk("busybox-1.36.1-r5\nnodash\n"); err == nil {
		t.Fatal("a malformed row must fail the whole result")
	}
}
