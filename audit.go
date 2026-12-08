package main

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

type Status string

const (
	StatusPass Status = "pass"
	StatusWarn Status = "warn"
	StatusFail Status = "fail"
	StatusInfo Status = "info"
)

type RedirectHop struct {
	URL        string `json:"url"`
	StatusCode int    `json:"status_code"`
}

type CheckResult struct {
	Name   string `json:"name"`
	Status Status `json:"status"`
	Value  string `json:"value,omitempty"`
	Detail string `json:"detail"`
	Hint   string `json:"hint,omitempty"`
	Points int    `json:"points"`
	MaxPts int    `json:"max_points"`
}

type Report struct {
	URL        string        `json:"url"`
	FinalURL   string        `json:"final_url,omitempty"`
	StatusCode int           `json:"status_code,omitempty"`
	Redirects  []RedirectHop `json:"redirects,omitempty"`
	Score      int           `json:"score"`
	Grade      string        `json:"grade"`
	Checks     []CheckResult `json:"checks,omitempty"`
	Error      string        `json:"error,omitempty"`
}

var (
	hstsMaxAgeRe   = regexp.MustCompile(`(?i)\bmax-age\s*=\s*(\d+)`)
	serverVerRe    = regexp.MustCompile(`/\d`)
	strongReferrer = map[string]bool{
		"no-referrer":                     true,
		"strict-origin":                   true,
		"strict-origin-when-cross-origin": true,
		"same-origin":                     true,
		"origin-when-cross-origin":        true,
	}
	gradeRanks = map[string]int{"A+": 6, "A": 5, "B": 4, "C": 3, "D": 2, "F": 1}
)

// NormalizeGrade validates and normalizes a grade string (A+, A, B, C, D, F).
func NormalizeGrade(g string) (string, bool) {
	u := strings.ToUpper(strings.TrimSpace(g))
	_, ok := gradeRanks[u]
	return u, ok
}

// MeetsMinGrade reports whether actual is at or above minGrade.
func MeetsMinGrade(actual, minGrade string) bool {
	return gradeRanks[strings.ToUpper(actual)] >= gradeRanks[strings.ToUpper(minGrade)]
}

func normalizeURL(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", fmt.Errorf("empty URL")
	}
	if !strings.Contains(s, "://") {
		s = "https://" + s
	}
	u, err := url.Parse(s)
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("invalid URL %q", raw)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", fmt.Errorf("unsupported scheme %q", u.Scheme)
	}
	return u.String(), nil
}

// AuditURL fetches rawURL (following up to 10 redirects) and audits security headers,
// redirect chain, cookie flags, and information-leak headers.
func AuditURL(ctx context.Context, rawURL string, baseClient *http.Client) Report {
	target, err := normalizeURL(rawURL)
	if err != nil {
		return Report{URL: rawURL, Grade: "F", Error: err.Error()}
	}

	var hops []RedirectHop
	client := &http.Client{
		Timeout:   baseClient.Timeout,
		Transport: baseClient.Transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return fmt.Errorf("stopped after 10 redirects")
			}
			code := 0
			if req.Response != nil {
				code = req.Response.StatusCode
			}
			hops = append(hops, RedirectHop{URL: via[len(via)-1].URL.String(), StatusCode: code})
			return nil
		},
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return Report{URL: target, Grade: "F", Error: err.Error()}
	}
	req.Header.Set("User-Agent", "headerscan/"+version)

	resp, err := client.Do(req)
	if err != nil {
		return Report{URL: target, Redirects: hops, Grade: "F", Error: err.Error()}
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
	}()

	finalURL := resp.Request.URL.String()
	isHTTPS := strings.EqualFold(resp.Request.URL.Scheme, "https")
	csp := strings.TrimSpace(resp.Header.Get("Content-Security-Policy"))
	checks := []CheckResult{
		checkTransport(target, isHTTPS, hops),
		checkHSTS(resp.Header.Get("Strict-Transport-Security"), isHTTPS),
		checkCSP(csp),
		checkXCTO(resp.Header.Get("X-Content-Type-Options")),
		checkClickjacking(resp.Header.Get("X-Frame-Options"), csp),
		checkReferrerPolicy(resp.Header.Get("Referrer-Policy")),
		checkPermissionsPolicy(resp.Header.Get("Permissions-Policy")),
		checkCOOP(resp.Header.Get("Cross-Origin-Opener-Policy")),
		checkCookies(resp.Cookies(), isHTTPS),
		checkInfoLeak(resp.Header),
	}

	score, hasFail := 0, false
	for _, c := range checks {
		score += c.Points
		if c.Status == StatusFail {
			hasFail = true
		}
	}

	return Report{
		URL:        target,
		FinalURL:   finalURL,
		StatusCode: resp.StatusCode,
		Redirects:  hops,
		Score:      score,
		Grade:      scoreToGrade(score, hasFail),
		Checks:     checks,
	}
}

func scoreToGrade(score int, hasFail bool) string {
	switch {
	case score >= 95 && !hasFail:
		return "A+"
	case score >= 85:
		return "A"
	case score >= 75:
		return "B"
	case score >= 60:
		return "C"
	case score >= 45:
		return "D"
	default:
		return "F"
	}
}

func checkTransport(startURL string, isHTTPS bool, hops []RedirectHop) CheckResult {
	startedHTTPS := strings.HasPrefix(strings.ToLower(startURL), "https://")
	if !isHTTPS {
		detail := "Served over plaintext HTTP"
		if startedHTTPS {
			detail = "Downgraded from HTTPS to plaintext HTTP"
		}
		return CheckResult{Name: "HTTPS & Redirects", Status: StatusFail, Detail: detail, Hint: "Redirect all HTTP traffic to HTTPS (301/308)", MaxPts: 15}
	}
	detail := "Direct HTTPS"
	if len(hops) > 0 && !startedHTTPS {
		detail = fmt.Sprintf("Upgraded HTTP -> HTTPS in %d hop(s)", len(hops))
	} else if len(hops) > 0 {
		detail = fmt.Sprintf("HTTPS (%d redirect hop(s))", len(hops))
	}
	return CheckResult{Name: "HTTPS & Redirects", Status: StatusPass, Detail: detail, Points: 15, MaxPts: 15}
}

func checkHSTS(val string, isHTTPS bool) CheckResult {
	v := strings.TrimSpace(val)
	r := CheckResult{Name: "Strict-Transport-Security", Value: v, MaxPts: 15}
	if !isHTTPS {
		r.Status, r.Detail, r.Hint = StatusFail, "Not applicable over plaintext HTTP", "Enable HTTPS and set Strict-Transport-Security: max-age=31536000; includeSubDomains"
		return r
	}
	if v == "" {
		r.Status, r.Detail, r.Hint = StatusFail, "Header missing", "Set Strict-Transport-Security: max-age=31536000; includeSubDomains"
		return r
	}
	m := hstsMaxAgeRe.FindStringSubmatch(v)
	if len(m) < 2 {
		r.Status, r.Points, r.Detail, r.Hint = StatusWarn, 5, "Missing max-age directive", "Include max-age=31536000; includeSubDomains"
		return r
	}
	age, _ := strconv.Atoi(m[1])
	if age < 31536000 {
		r.Status, r.Points, r.Detail, r.Hint = StatusWarn, 10, fmt.Sprintf("max-age=%d is below 1 year (31536000)", age), "Increase max-age to at least 31536000"
		return r
	}
	if !strings.Contains(strings.ToLower(v), "includesubdomains") {
		r.Status, r.Points, r.Detail, r.Hint = StatusWarn, 12, "Present, but missing includeSubDomains", "Add includeSubDomains to protect subdomains"
		return r
	}
	r.Status, r.Points, r.Detail = StatusPass, 15, "Strong HSTS policy"
	return r
}

func checkCSP(val string) CheckResult {
	r := CheckResult{Name: "Content-Security-Policy", Value: val, MaxPts: 20}
	if val == "" {
		r.Status, r.Detail, r.Hint = StatusFail, "Header missing", "Add Content-Security-Policy: default-src 'self'"
		return r
	}
	low := strings.ToLower(val)
	var issues []string
	for _, tok := range []string{"'unsafe-inline'", "'unsafe-eval'"} {
		if strings.Contains(low, tok) {
			issues = append(issues, tok)
		}
	}
	if len(issues) > 0 {
		r.Status, r.Points, r.Detail, r.Hint = StatusWarn, 12, "Allows "+strings.Join(issues, ", "), "Replace unsafe directives with nonces or hashes"
		return r
	}
	r.Status, r.Points, r.Detail = StatusPass, 20, "Policy present without unsafe directives"
	return r
}

func checkXCTO(val string) CheckResult {
	v := strings.TrimSpace(val)
	if strings.EqualFold(v, "nosniff") {
		return CheckResult{Name: "X-Content-Type-Options", Status: StatusPass, Value: v, Detail: "nosniff enabled", Points: 10, MaxPts: 10}
	}
	detail := "Header missing"
	if v != "" {
		detail = fmt.Sprintf("Unexpected value %q", v)
	}
	return CheckResult{Name: "X-Content-Type-Options", Status: StatusFail, Value: v, Detail: detail, Hint: "Set X-Content-Type-Options: nosniff", MaxPts: 10}
}

func checkClickjacking(xfo, csp string) CheckResult {
	v := strings.TrimSpace(xfo)
	if strings.Contains(strings.ToLower(csp), "frame-ancestors") {
		if v == "" {
			v = "CSP frame-ancestors"
		}
		return CheckResult{Name: "Clickjacking Protection", Status: StatusPass, Value: v, Detail: "Protected via CSP frame-ancestors", Points: 10, MaxPts: 10}
	}
	if strings.EqualFold(v, "DENY") || strings.EqualFold(v, "SAMEORIGIN") {
		return CheckResult{Name: "Clickjacking Protection", Status: StatusPass, Value: v, Detail: "Protected via X-Frame-Options", Points: 10, MaxPts: 10}
	}
	return CheckResult{Name: "Clickjacking Protection", Status: StatusFail, Value: v, Detail: "Missing X-Frame-Options and CSP frame-ancestors", Hint: "Set X-Frame-Options: DENY (or CSP frame-ancestors 'none')", MaxPts: 10}
}

func checkReferrerPolicy(val string) CheckResult {
	v := strings.TrimSpace(val)
	if v == "" {
		return CheckResult{Name: "Referrer-Policy", Status: StatusFail, Detail: "Header missing", Hint: "Set Referrer-Policy: strict-origin-when-cross-origin", MaxPts: 10}
	}
	parts := strings.Split(v, ",")
	effective := strings.ToLower(strings.TrimSpace(parts[len(parts)-1]))
	if strongReferrer[effective] {
		return CheckResult{Name: "Referrer-Policy", Status: StatusPass, Value: v, Detail: "Strong referrer policy", Points: 10, MaxPts: 10}
	}
	return CheckResult{Name: "Referrer-Policy", Status: StatusWarn, Value: v, Detail: fmt.Sprintf("Weak policy %q", effective), Hint: "Use strict-origin-when-cross-origin or no-referrer", Points: 5, MaxPts: 10}
}

func checkPermissionsPolicy(val string) CheckResult {
	v := strings.TrimSpace(val)
	if v == "" {
		return CheckResult{Name: "Permissions-Policy", Status: StatusWarn, Detail: "Header missing", Hint: "Set Permissions-Policy to restrict camera, microphone, geolocation", MaxPts: 5}
	}
	return CheckResult{Name: "Permissions-Policy", Status: StatusPass, Value: v, Detail: "Feature restrictions configured", Points: 5, MaxPts: 5}
}

func checkCOOP(val string) CheckResult {
	v := strings.TrimSpace(val)
	if low := strings.ToLower(v); low == "same-origin" || low == "same-origin-allow-popups" {
		return CheckResult{Name: "Cross-Origin-Opener-Policy", Status: StatusPass, Value: v, Detail: "Cross-origin isolation configured", Points: 5, MaxPts: 5}
	}
	detail := "Header missing"
	if v != "" {
		detail = fmt.Sprintf("Weak value %q", v)
	}
	return CheckResult{Name: "Cross-Origin-Opener-Policy", Status: StatusWarn, Value: v, Detail: detail, Hint: "Set Cross-Origin-Opener-Policy: same-origin", MaxPts: 5}
}

func checkCookies(cookies []*http.Cookie, isHTTPS bool) CheckResult {
	if len(cookies) == 0 {
		return CheckResult{Name: "Set-Cookie Flags", Status: StatusInfo, Detail: "No cookies set", Points: 5, MaxPts: 5}
	}
	var issues []string
	for _, c := range cookies {
		var missing []string
		if !c.Secure && isHTTPS {
			missing = append(missing, "Secure")
		}
		if !c.HttpOnly {
			missing = append(missing, "HttpOnly")
		}
		if c.SameSite == http.SameSiteDefaultMode {
			missing = append(missing, "SameSite")
		} else if c.SameSite == http.SameSiteNoneMode && !c.Secure {
			missing = append(missing, "Secure(for SameSite=None)")
		}
		if len(missing) > 0 {
			issues = append(issues, fmt.Sprintf("%s missing %s", c.Name, strings.Join(missing, "/")))
		}
	}
	if len(issues) == 0 {
		return CheckResult{Name: "Set-Cookie Flags", Status: StatusPass, Detail: fmt.Sprintf("%d cookie(s) properly flagged", len(cookies)), Points: 5, MaxPts: 5}
	}
	return CheckResult{Name: "Set-Cookie Flags", Status: StatusWarn, Detail: strings.Join(issues, "; "), Hint: "Add Secure; HttpOnly; SameSite=Lax to sensitive cookies", MaxPts: 5}
}

func checkInfoLeak(h http.Header) CheckResult {
	var leaks []string
	if srv := strings.TrimSpace(h.Get("Server")); srv != "" && serverVerRe.MatchString(srv) {
		leaks = append(leaks, "Server: "+srv)
	}
	for _, hdr := range []string{"X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version"} {
		if v := strings.TrimSpace(h.Get(hdr)); v != "" {
			leaks = append(leaks, hdr+": "+v)
		}
	}
	if len(leaks) == 0 {
		return CheckResult{Name: "Information Leakage", Status: StatusPass, Detail: "No version-leaking headers detected", Points: 5, MaxPts: 5}
	}
	val := strings.Join(leaks, ", ")
	return CheckResult{Name: "Information Leakage", Status: StatusWarn, Value: val, Detail: "Exposes server/runtime details: " + val, Hint: "Remove X-Powered-By and hide version numbers in Server", MaxPts: 5}
}
