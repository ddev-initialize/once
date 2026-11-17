package main

import (
	"embed"
	"encoding/base64"
	"errors"
	"html/template"
	"log"
	"net/http"
	"os"
	"sync"
	"time"
)

//go:embed templates
var files embed.FS

const (
	maxRows  = 50
	maxBytes = 64 << 10
)

type expiry struct {
	Value, Label string
	TTL          time.Duration
}

var expiries = []expiry{
	{"10m", "10 min", 10 * time.Minute},
	{"1h", "1 hour", time.Hour},
	{"1d", "1 day", 24 * time.Hour},
	{"7d", "7 days", 7 * 24 * time.Hour},
}

var pages = map[string]*template.Template{}

func init() {
	for _, name := range []string{"new", "created", "peek", "secret", "gone"} {
		pages[name] = template.Must(template.ParseFS(files, "templates/layout.html", "templates/"+name+".html"))
	}
}

func main() {
	store, err := Open(envOr("DATA_DIR", "data"))
	if err != nil {
		log.Fatal(err)
	}
	go func() {
		for range time.Tick(5 * time.Minute) {
			if err := store.DeleteExpired(); err != nil {
				log.Print(err)
			}
		}
	}()
	server := &http.Server{
		Addr:              ":" + envOr("PORT", "8080"),
		Handler:           routes(store),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	log.Fatal(server.ListenAndServe())
}

func routes(store *Store) http.Handler {
	mux := http.NewServeMux()
	limiter := &createLimiter{tokens: createBurst, refilled: time.Now()}
	for _, asset := range []string{"style.css", "once.js"} {
		mux.HandleFunc("GET /"+asset, func(w http.ResponseWriter, r *http.Request) {
			http.ServeFileFS(w, r, files, "templates/"+asset)
		})
	}

	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		render(w, http.StatusOK, "new", newForm(""))
	})

	mux.HandleFunc("POST /{$}", func(w http.ResponseWriter, r *http.Request) {
		if !limiter.allow(time.Now()) {
			w.Header().Set("Retry-After", "6")
			render(w, http.StatusTooManyRequests, "new", newForm("too many creates; try again shortly"))
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
		if err := r.ParseForm(); err != nil {
			render(w, http.StatusRequestEntityTooLarge, "new", newForm("too large"))
			return
		}
		// once.js encrypts in the browser and posts only ciphertext and an auth hash.
		data, dataErr := decode(r.PostFormValue("data"))
		auth, authErr := decode(r.PostFormValue("auth"))
		exp, ok := findExpiry(r.PostFormValue("expires"))
		if dataErr != nil || len(data) < 12+16 || authErr != nil || len(auth) != 32 || !ok {
			render(w, http.StatusBadRequest, "new", newForm("nothing to share"))
			return
		}
		id, err := store.Create(data, auth, exp.TTL)
		if err != nil {
			serverError(w, err)
			return
		}
		// once.js appends the #key, which this server never sees.
		render(w, http.StatusOK, "created", origin(r)+"/s/"+id)
	})

	// GET only shows a button, so link previews can't burn the secret.
	mux.HandleFunc("GET /s/{id}", func(w http.ResponseWriter, r *http.Request) {
		if !store.Exists(r.PathValue("id")) {
			render(w, http.StatusNotFound, "gone", nil)
			return
		}
		render(w, http.StatusOK, "peek", nil)
	})

	// Returns ciphertext only; once.js decrypts it with the #key.
	mux.HandleFunc("POST /s/{id}", func(w http.ResponseWriter, r *http.Request) {
		auth, _ := decode(r.PostFormValue("auth"))
		data, err := store.Take(r.PathValue("id"), auth)
		if errors.Is(err, errGone) {
			render(w, http.StatusNotFound, "gone", nil)
			return
		}
		if err != nil {
			serverError(w, err)
			return
		}
		render(w, http.StatusOK, "secret", base64.RawURLEncoding.EncodeToString(data))
	})

	return http.NewCrossOriginProtection().Handler(secureHeaders(mux))
}

const (
	createBurst    = 10
	createInterval = 6 * time.Second
)

// A global bucket avoids relying on spoofable forwarded client IP headers.
type createLimiter struct {
	mu       sync.Mutex
	tokens   int
	refilled time.Time
}

func (l *createLimiter) allow(now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if refill := int(now.Sub(l.refilled) / createInterval); refill > 0 {
		l.tokens = min(createBurst, l.tokens+refill)
		l.refilled = l.refilled.Add(time.Duration(refill) * createInterval)
	}
	if l.tokens == 0 {
		return false
	}
	l.tokens--
	return true
}

func secureHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Cache-Control", "no-store")
		h.Set("Strict-Transport-Security", "max-age=31536000")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		next.ServeHTTP(w, r)
	})
}

func decode(s string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(s)
}

func newForm(errMsg string) map[string]any {
	return map[string]any{"Rows": make([]struct{}, maxRows), "Expiries": expiries, "Error": errMsg}
}

func findExpiry(value string) (expiry, bool) {
	for _, e := range expiries {
		if e.Value == value {
			return e, true
		}
	}
	return expiry{}, false
}

func origin(r *http.Request) string {
	if r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https" {
		return "https://" + r.Host
	}
	return "http://" + r.Host
}

func render(w http.ResponseWriter, status int, name string, data any) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	if err := pages[name].ExecuteTemplate(w, "layout", data); err != nil {
		log.Print(err)
	}
}

func serverError(w http.ResponseWriter, err error) {
	log.Print(err)
	http.Error(w, "something went wrong", http.StatusInternalServerError)
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
