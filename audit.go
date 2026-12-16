package main

import (
	"net/http"
	"strconv"
	"strings"
)

// Result is the audit outcome for a single URL.
type Result struct {
	URL        string   `json:"url"`
	StatusCode int      `json:"status_code"`
	Score      int      `json:"score"`
	MaxScore   int      `json:"max_score"`
	Missing    []string `json:"missing"`
	Error      string   `json:"error,omitempty"`
}

type headerCheck struct {
	name string
	ok   func(http.Header) bool
}

var headerChecks = []headerCheck{
	{"strict-transport-security", hasPositiveHSTS},
	{"content-security-policy", func(h http.Header) bool { return h.Get("Content-Security-Policy") != "" }},
	{"x-content-type-options", func(h http.Header) bool {
		return strings.EqualFold(strings.TrimSpace(h.Get("X-Content-Type-Options")), "nosniff")
	}},
	{"x-frame-options", hasFrameProtection},
	{"referrer-policy", func(h http.Header) bool { return h.Get("Referrer-Policy") != "" }},
	{"permissions-policy", func(h http.Header) bool { return h.Get("Permissions-Policy") != "" }},
}

// AuditAll requests every URL and returns one result per input line.
func AuditAll(client *http.Client, urls []string) []Result {
	results := make([]Result, 0, len(urls))
	for _, raw := range urls {
		results = append(results, AuditURL(client, raw))
	}
	return results
}

// AuditURL requests one URL and scores the response headers.
func AuditURL(client *http.Client, raw string) Result {
	res := Result{URL: raw, MaxScore: len(headerChecks)}
	req, err := http.NewRequest(http.MethodGet, raw, nil)
	if err != nil {
		res.Error = err.Error()
		res.Missing = allCheckNames()
		return res
	}
	req.Header.Set("User-Agent", "hadit/0.1")
	resp, err := client.Do(req)
	if err != nil {
		res.Error = err.Error()
		res.Missing = allCheckNames()
		return res
	}
	defer resp.Body.Close()
	res.StatusCode = resp.StatusCode
	res.Score, res.Missing = scoreHeaders(resp.Header)
	return res
}

func scoreHeaders(h http.Header) (int, []string) {
	score := 0
	missing := make([]string, 0, len(headerChecks))
	for _, check := range headerChecks {
		if check.ok(h) {
			score++
		} else {
			missing = append(missing, check.name)
		}
	}
	return score, missing
}

func allCheckNames() []string {
	names := make([]string, 0, len(headerChecks))
	for _, check := range headerChecks {
		names = append(names, check.name)
	}
	return names
}

func hasPositiveHSTS(h http.Header) bool {
	for _, value := range h.Values("Strict-Transport-Security") {
		for _, part := range strings.Split(value, ";") {
			part = strings.TrimSpace(strings.ToLower(part))
			if !strings.HasPrefix(part, "max-age=") {
				continue
			}
			raw := strings.Trim(strings.TrimPrefix(part, "max-age="), "\"")
			seconds, err := strconv.Atoi(strings.TrimSpace(raw))
			if err == nil && seconds > 0 {
				return true
			}
		}
	}
	return false
}

func hasFrameProtection(h http.Header) bool {
	switch strings.ToUpper(strings.TrimSpace(h.Get("X-Frame-Options"))) {
	case "DENY", "SAMEORIGIN":
		return true
	}
	return strings.Contains(strings.ToLower(h.Get("Content-Security-Policy")), "frame-ancestors")
}
