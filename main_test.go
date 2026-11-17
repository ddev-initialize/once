package main

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

// The server only handles opaque bytes; encryption happens in once.js.

var linkPattern = regexp.MustCompile(`/s/([A-Z2-7]{26})"`)

func setup(t *testing.T) (*Store, http.Handler) {
	t.Helper()
	store, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return store, routes(store)
}

func do(h http.Handler, method, path string, form url.Values) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func random(n int) []byte {
	b := make([]byte, n)
	rand.Read(b)
	return b
}

func enc(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// create posts a fake ciphertext and returns the secret's id.
func create(t *testing.T, h http.Handler, data, auth []byte) string {
	t.Helper()
	w := do(h, "POST", "/", url.Values{"data": {enc(data)}, "auth": {enc(auth)}, "expires": {"1h"}})
	if w.Code != http.StatusOK {
		t.Fatalf("create: got %d", w.Code)
	}
	m := linkPattern.FindStringSubmatch(w.Body.String())
	if m == nil {
		t.Fatal("create: no share link in response")
	}
	return m[1]
}

func TestOneTimeFlow(t *testing.T) {
	_, h := setup(t)
	data, auth := random(64), random(32)
	id := create(t, h, data, auth)

	for range 2 {
		if w := do(h, "GET", "/s/"+id, nil); w.Code != http.StatusOK {
			t.Fatalf("peek: got %d (must not consume)", w.Code)
		}
	}

	w := do(h, "POST", "/s/"+id, url.Values{"auth": {enc(auth)}})
	if w.Code != http.StatusOK {
		t.Fatalf("reveal: got %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), enc(data)) {
		t.Error("reveal: ciphertext missing from page")
	}

	if w := do(h, "POST", "/s/"+id, url.Values{"auth": {enc(auth)}}); w.Code != http.StatusNotFound {
		t.Fatalf("second reveal: got %d, want 404", w.Code)
	}
	if w := do(h, "GET", "/s/"+id, nil); w.Code != http.StatusNotFound {
		t.Fatalf("peek after reveal: got %d, want 404", w.Code)
	}
}

func TestWrongAuthDoesNotBurn(t *testing.T) {
	_, h := setup(t)
	auth := random(32)
	id := create(t, h, random(64), auth)

	for _, bad := range []string{"", "nope", enc(random(32))} {
		if w := do(h, "POST", "/s/"+id, url.Values{"auth": {bad}}); w.Code != http.StatusNotFound {
			t.Fatalf("auth %q: got %d, want 404", bad, w.Code)
		}
	}
	if w := do(h, "POST", "/s/"+id, url.Values{"auth": {enc(auth)}}); w.Code != http.StatusOK {
		t.Fatalf("right auth after wrong ones: got %d", w.Code)
	}
}

func TestAuthNotStoredRaw(t *testing.T) {
	store, h := setup(t)
	auth := random(32)
	id := create(t, h, random(64), auth)

	file, err := os.ReadFile(filepath.Join(store.dir, id))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(file, auth) {
		t.Error("auth stored unhashed")
	}
}

func TestBadIDs(t *testing.T) {
	_, h := setup(t)
	for _, id := range []string{"..%2F..%2Fetc%2Fpasswd", ".tmp-123", "short"} {
		if w := do(h, "GET", "/s/"+id, nil); w.Code != http.StatusNotFound {
			t.Errorf("id %q: got %d, want 404", id, w.Code)
		}
	}
}

func TestExpiry(t *testing.T) {
	store, _ := setup(t)
	auth := random(32)
	id, err := store.Create(random(64), auth, -time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if store.Exists(id) {
		t.Error("expired secret still exists")
	}
	if _, err := store.Take(id, auth); err != errGone {
		t.Errorf("take expired: got %v, want errGone", err)
	}
	if err := store.DeleteExpired(); err != nil {
		t.Fatal(err)
	}
	if entries, _ := os.ReadDir(store.dir); len(entries) != 0 {
		t.Errorf("sweep left %d files", len(entries))
	}
}

func TestCreateRejects(t *testing.T) {
	_, h := setup(t)
	data, auth := enc(random(64)), enc(random(32))
	cases := map[string]struct {
		form url.Values
		want int
	}{
		"no data":    {url.Values{"auth": {auth}, "expires": {"1h"}}, http.StatusBadRequest},
		"short auth": {url.Values{"data": {data}, "auth": {enc(random(8))}, "expires": {"1h"}}, http.StatusBadRequest},
		"bad expiry": {url.Values{"data": {data}, "auth": {auth}, "expires": {"99y"}}, http.StatusBadRequest},
		"too large":  {url.Values{"data": {enc(random(maxBytes))}, "auth": {auth}, "expires": {"1h"}}, http.StatusRequestEntityTooLarge},
	}
	for name, c := range cases {
		if w := do(h, "POST", "/", c.form); w.Code != c.want {
			t.Errorf("%s: got %d, want %d", name, w.Code, c.want)
		}
	}
}

func TestCrossOriginBlocked(t *testing.T) {
	_, h := setup(t)
	r := httptest.NewRequest("POST", "/", strings.NewReader("expires=1h"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Sec-Fetch-Site", "cross-site")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusForbidden {
		t.Fatalf("got %d, want 403", w.Code)
	}
}

func TestSecurityHeaders(t *testing.T) {
	_, h := setup(t)
	w := do(h, "GET", "/", nil)
	for header, want := range map[string]string{
		"Referrer-Policy":            "no-referrer",
		"Cache-Control":              "no-store",
		"Strict-Transport-Security":  "max-age=31536000",
		"Permissions-Policy":         "camera=(), microphone=(), geolocation=()",
		"Cross-Origin-Opener-Policy": "same-origin",
	} {
		if got := w.Header().Get(header); got != want {
			t.Errorf("%s: got %q, want %q", header, got, want)
		}
	}
	if !strings.Contains(w.Header().Get("Content-Security-Policy"), "default-src 'none'") {
		t.Error("missing strict CSP")
	}
}

func TestSweepPreservesTemporaryFiles(t *testing.T) {
	store, _ := setup(t)
	tmp, err := os.CreateTemp(store.dir, ".tmp-")
	if err != nil {
		t.Fatal(err)
	}
	defer tmp.Close()
	if err := store.DeleteExpired(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(tmp.Name()); err != nil {
		t.Fatalf("active temporary file removed: %v", err)
	}
}

func TestSweepPreservesLiveSecretsAndRemovesMalformedFiles(t *testing.T) {
	store, _ := setup(t)
	data, auth := random(64), random(32)
	id, err := store.Create(data, auth, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	malformed := filepath.Join(store.dir, rand.Text())
	if err := os.WriteFile(malformed, []byte{1, 2, 3}, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := store.DeleteExpired(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(malformed); !os.IsNotExist(err) {
		t.Fatalf("malformed file was not removed: %v", err)
	}
	got, err := store.Take(id, auth)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("live secret changed by sweep: %v", err)
	}
}

func TestCreateRateLimit(t *testing.T) {
	_, h := setup(t)
	auth := random(32)
	id := create(t, h, random(64), auth)
	for range createBurst - 1 {
		create(t, h, random(64), random(32))
	}
	form := url.Values{"data": {enc(random(64))}, "auth": {enc(random(32))}, "expires": {"1h"}}
	w := do(h, "POST", "/", form)
	if w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") != "6" {
		t.Fatalf("rate limit: got %d, retry %q", w.Code, w.Header().Get("Retry-After"))
	}
	if w := do(h, "GET", "/", nil); w.Code != http.StatusOK {
		t.Fatalf("GET limited: %d", w.Code)
	}
	if w := do(h, "POST", "/s/"+id, url.Values{"auth": {enc(auth)}}); w.Code != http.StatusOK {
		t.Fatalf("reveal limited: %d", w.Code)
	}
}

func TestCreateLimiterRefill(t *testing.T) {
	now := time.Now()
	l := &createLimiter{refilled: now}
	if l.allow(now.Add(createInterval - time.Nanosecond)) {
		t.Fatal("refilled too early")
	}
	if !l.allow(now.Add(createInterval)) {
		t.Fatal("did not refill")
	}
	if l.allow(now.Add(createInterval)) {
		t.Fatal("reused token")
	}
	for range createBurst {
		if !l.allow(now.Add(time.Hour)) {
			t.Fatal("burst did not refill")
		}
	}
	if l.allow(now.Add(time.Hour)) {
		t.Fatal("refill exceeded burst")
	}
}

func TestConcurrentCreateLimiter(t *testing.T) {
	now := time.Now()
	l := &createLimiter{tokens: 1, refilled: now}
	allowed := make(chan bool, createBurst)
	var wg sync.WaitGroup
	for range createBurst {
		wg.Go(func() {
			allowed <- l.allow(now)
		})
	}
	wg.Wait()
	close(allowed)
	count := 0
	for ok := range allowed {
		if ok {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("allowed %d requests with one token", count)
	}
}
