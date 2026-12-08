package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func setStrongHeaders(h http.Header) {
	h.Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains; preload")
	h.Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "strict-origin-when-cross-origin")
	h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
}

func TestAuditPerfectHTTPS(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		setStrongHeaders(w.Header())
		http.SetCookie(w, &http.Cookie{
			Name:     "session",
			Value:    "abc",
			Secure:   true,
			HttpOnly: true,
			SameSite: http.SameSiteLaxMode,
		})
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	rep := AuditURL(context.Background(), srv.URL, srv.Client())
	if rep.Error != "" {
		t.Fatalf("unexpected error: %s", rep.Error)
	}
	if rep.Score != 100 || rep.Grade != "A+" {
		t.Fatalf("got score=%d grade=%s, want 100 A+", rep.Score, rep.Grade)
	}
	if rep.StatusCode != http.StatusOK {
		t.Fatalf("got status %d, want 200", rep.StatusCode)
	}
}

func TestAuditWeakPlainHTTP(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "nginx/1.24.0")
		w.Header().Set("X-Powered-By", "Express")
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: "123"})
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	rep := AuditURL(context.Background(), srv.URL, srv.Client())
	if rep.Error != "" {
		t.Fatalf("unexpected error: %s", rep.Error)
	}
	if rep.Grade != "F" {
		t.Fatalf("got grade %s (score %d), want F", rep.Grade, rep.Score)
	}
	if rep.Score != 0 {
		t.Fatalf("got score %d, want 0", rep.Score)
	}
}

func TestAuditHTTPRedirectToHTTPS(t *testing.T) {
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		setStrongHeaders(w.Header())
		w.WriteHeader(http.StatusOK)
	}))
	defer tlsSrv.Close()

	httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, tlsSrv.URL+"/app", http.StatusMovedPermanently)
	}))
	defer httpSrv.Close()

	rep := AuditURL(context.Background(), httpSrv.URL, tlsSrv.Client())
	if rep.Error != "" {
		t.Fatalf("unexpected error: %s", rep.Error)
	}
	if len(rep.Redirects) != 1 {
		t.Fatalf("got %d redirects, want 1", len(rep.Redirects))
	}
	if rep.Redirects[0].StatusCode != http.StatusMovedPermanently {
		t.Fatalf("got redirect status %d, want 301", rep.Redirects[0].StatusCode)
	}
	if rep.Grade != "A+" {
		t.Fatalf("got grade %s (score %d), want A+", rep.Grade, rep.Score)
	}
	if !strings.Contains(rep.Checks[0].Detail, "Upgraded HTTP -> HTTPS") {
		t.Fatalf("expected HTTP -> HTTPS detail, got %q", rep.Checks[0].Detail)
	}
}

func TestAuditPartialWarnings(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Strict-Transport-Security", "max-age=86400")
		w.Header().Set("Content-Security-Policy", "default-src 'self' 'unsafe-inline'; frame-ancestors 'self'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "unsafe-url")
		w.Header().Set("Server", "Apache/2.4.58")
		http.SetCookie(w, &http.Cookie{
			Name:     "prefs",
			Value:    "dark",
			Secure:   true,
			SameSite: http.SameSiteNoneMode,
		})
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	rep := AuditURL(context.Background(), srv.URL, srv.Client())
	if rep.Error != "" {
		t.Fatalf("unexpected error: %s", rep.Error)
	}

	byName := make(map[string]CheckResult, len(rep.Checks))
	for _, c := range rep.Checks {
		byName[c.Name] = c
	}

	if byName["Strict-Transport-Security"].Status != StatusWarn {
		t.Errorf("HSTS status = %s, want warn", byName["Strict-Transport-Security"].Status)
	}
	if byName["Content-Security-Policy"].Status != StatusWarn {
		t.Errorf("CSP status = %s, want warn", byName["Content-Security-Policy"].Status)
	}
	if byName["Clickjacking Protection"].Status != StatusPass {
		t.Errorf("Clickjacking status = %s, want pass via CSP frame-ancestors", byName["Clickjacking Protection"].Status)
	}
	if byName["Referrer-Policy"].Status != StatusWarn {
		t.Errorf("Referrer-Policy status = %s, want warn", byName["Referrer-Policy"].Status)
	}
	if byName["Set-Cookie Flags"].Status != StatusWarn {
		t.Errorf("Set-Cookie status = %s, want warn (missing HttpOnly)", byName["Set-Cookie Flags"].Status)
	}
	if byName["Information Leakage"].Status != StatusWarn {
		t.Errorf("InfoLeak status = %s, want warn", byName["Information Leakage"].Status)
	}
}

func TestCheckHSTSVariants(t *testing.T) {
	if r := checkHSTS("max-age=31536000", true); r.Status != StatusWarn || r.Points != 12 {
		t.Errorf("missing includeSubDomains: got %+v", r)
	}
	if r := checkHSTS("includeSubDomains", true); r.Status != StatusWarn || r.Points != 5 {
		t.Errorf("missing max-age: got %+v", r)
	}
	if r := checkHSTS("", true); r.Status != StatusFail || r.Points != 0 {
		t.Errorf("empty HSTS: got %+v", r)
	}
}

func TestGradeHelpers(t *testing.T) {
	if g, ok := NormalizeGrade("a+"); !ok || g != "A+" {
		t.Fatalf("NormalizeGrade(a+) = %q, %v", g, ok)
	}
	if _, ok := NormalizeGrade("Z"); ok {
		t.Fatalf("expected invalid grade Z")
	}
	if !MeetsMinGrade("A+", "B") || !MeetsMinGrade("B", "B") {
		t.Fatalf("expected A+ and B to meet min grade B")
	}
	if MeetsMinGrade("C", "B") {
		t.Fatalf("expected C not to meet min grade B")
	}
}

func TestRunCLIFlagsAndExitCodes(t *testing.T) {
	strongSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		setStrongHeaders(w.Header())
		w.WriteHeader(http.StatusOK)
	}))
	defer strongSrv.Close()

	weakSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer weakSrv.Close()

	// Passing --min-grade B with trailing flags + --json.
	var out, errBuf bytes.Buffer
	code := run([]string{strongSrv.URL, "--min-grade", "B", "--json"}, &out, &errBuf, strongSrv.Client())
	if code != 0 {
		t.Fatalf("expected exit 0, got %d (stderr: %s)", code, errBuf.String())
	}
	var rep Report
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("invalid json output: %v\n%s", err, out.String())
	}
	if rep.Grade != "A+" {
		t.Fatalf("json grade = %s, want A+", rep.Grade)
	}

	// Failing --min-grade B on weak server.
	out.Reset()
	errBuf.Reset()
	code = run([]string{weakSrv.URL, "--min-grade", "B", "--no-color"}, &out, &errBuf, weakSrv.Client())
	if code != 1 {
		t.Fatalf("expected exit 1 for below min-grade, got %d", code)
	}
	if !strings.Contains(out.String(), "[F ") || !strings.Contains(out.String(), "Fix:") {
		t.Fatalf("unexpected text output:\n%s", out.String())
	}

	// Multiple URLs JSON array output.
	out.Reset()
	errBuf.Reset()
	code = run([]string{"--json", strongSrv.URL, weakSrv.URL}, &out, &errBuf, strongSrv.Client())
	if code != 0 {
		t.Fatalf("expected exit 0 without --min-grade, got %d", code)
	}
	var reps []Report
	if err := json.Unmarshal(out.Bytes(), &reps); err != nil || len(reps) != 2 {
		t.Fatalf("expected 2-element json array, err=%v len=%d", err, len(reps))
	}

	// Version flag.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"--version"}, &out, &errBuf, nil); code != 0 || !strings.HasPrefix(out.String(), "headerscan ") {
		t.Fatalf("version flag failed: code=%d out=%q", code, out.String())
	}

	// Invalid --min-grade.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{strongSrv.URL, "--min-grade", "Q"}, &out, &errBuf, strongSrv.Client()); code != 2 {
		t.Fatalf("expected exit 2 on invalid --min-grade, got %d", code)
	}
}
