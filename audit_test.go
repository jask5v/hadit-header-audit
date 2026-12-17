package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadTargets(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "urls.txt")
	body := "# comment\n\nhttps://one.test\nhttps://two.test\n"
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	targets, err := loadTargets(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(targets) != 2 || targets[0] != "https://one.test" || targets[1] != "https://two.test" {
		t.Fatalf("unexpected targets: %#v", targets)
	}
}

func TestScoreHeadersFull(t *testing.T) {
	h := http.Header{}
	h.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
	h.Set("Content-Security-Policy", "default-src 'self'")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Permissions-Policy", "geolocation=()")
	score, missing := scoreHeaders(h)
	if score != 6 || len(missing) != 0 {
		t.Fatalf("score=%d missing=%v", score, missing)
	}
}

func TestScoreHeadersMissing(t *testing.T) {
	h := http.Header{}
	h.Set("Strict-Transport-Security", "max-age=0")
	h.Set("X-Frame-Options", "ALLOWALL")
	score, missing := scoreHeaders(h)
	if score != 0 {
		t.Fatalf("score=%d", score)
	}
	if strings.Join(missing, ",") != "strict-transport-security,content-security-policy,x-content-type-options,x-frame-options,referrer-policy,permissions-policy" {
		t.Fatalf("missing=%v", missing)
	}
}

func TestAuditURL(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "frame-ancestors 'none'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	res := AuditURL(server.Client(), server.URL)
	if res.Error != "" {
		t.Fatalf("error: %s", res.Error)
	}
	if res.StatusCode != 200 || res.Score != 3 || res.MaxScore != 6 {
		t.Fatalf("unexpected result: %#v", res)
	}
}

func TestWriteJSON(t *testing.T) {
	var buf bytes.Buffer
	results := []Result{{URL: "https://one.test", Score: 3, MaxScore: 6, Missing: []string{"x-frame-options"}}}
	if err := writeJSON(&buf, results, 3); err != nil {
		t.Fatal(err)
	}
	var got report
	if err := json.Unmarshal(buf.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.MinScore != 3 || len(got.Results) != 1 || got.Results[0].URL != "https://one.test" {
		t.Fatalf("unexpected report: %#v", got)
	}
}
