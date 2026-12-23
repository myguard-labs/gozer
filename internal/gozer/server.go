package gozer

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
	"unicode"
)

// Engine is the backend the server dispatches to. *Backends is the production
// implementation; tests inject a fake to exercise the HTTP layer without live
// razor/pyzor network calls.
type Engine interface {
	Check(msg []byte) (Verdict, bool)
	Report(msg []byte) ReportResult
	Revoke(msg []byte) ReportResult
	HasRazorIdentity() bool
}

// Server is the HTTP front-end: auth, body limits, the bounded-concurrency
// gate, the /check verdict cache, and fail-open dispatch to the engine.
type Server struct {
	cfg     *Config
	engine  Engine
	cache   Cache
	sem     chan struct{}
	flights flightGroup
	waiting atomic.Int32 // requests waiting for a slot
	metrics *Metrics
	info    *log.Logger // access/info — stdout when GOZER_LOG_STDOUT, else stderr
	errl    *log.Logger // errors/warnings — always stderr
}

// newLoggers builds the info (stdout-toggle) and error (always-stderr) loggers.
func newLoggers(cfg *Config) (info, errl *log.Logger) {
	var infoW io.Writer = os.Stderr
	if cfg.LogStdout {
		infoW = os.Stdout
	}
	return log.New(infoW, "[gozer] ", 0), log.New(os.Stderr, "[gozer] ", 0)
}

// NewServer builds the server, its backends and its cache from cfg. It fails on a
// server list or an account that cannot be used as given.
func NewServer(cfg *Config) (*Server, error) {
	cfg.sanitize() // re-clamp after any CLI-flag overlay so make(chan) can't panic
	info, errl := newLoggers(cfg)
	s := &Server{cfg: cfg, sem: make(chan struct{}, cfg.MaxConcurrent), metrics: NewMetrics(), info: info, errl: errl}
	// Backend/cache diagnostics are mostly errors → route them to stderr.
	b, err := NewBackends(cfg, s.errf, s.metrics)
	if err != nil {
		return nil, err
	}
	s.engine = b
	s.cache = NewCache(cfg, s.errf, s.metrics)
	return s, nil
}

// NewServerWithEngine builds a server around a supplied engine and cache (for
// tests). A nil cache disables caching.
func NewServerWithEngine(cfg *Config, engine Engine, cache Cache) *Server {
	cfg.sanitize()
	info, errl := newLoggers(cfg)
	return &Server{cfg: cfg, engine: engine, cache: cache, sem: make(chan struct{}, cfg.MaxConcurrent), metrics: NewMetrics(), info: info, errl: errl}
}

// logf writes an info/access line (stdout when GOZER_LOG_STDOUT is set).
func (s *Server) logf(format string, a ...any) { s.info.Print(logLine(format, a...)) }

// errf writes an error/warning line — always to stderr regardless of the
// stdout toggle, so a log shipper can separate and alert on the error stream.
func (s *Server) errf(format string, a ...any) { s.errl.Print(logLine(format, a...)) }

// logLine formats one line. Error texts can hold what a remote server sent, so
// control characters become spaces: they could forge lines or drive a terminal.
func logLine(format string, a ...any) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r == '\u2028' || r == '\u2029' {
			return ' '
		}
		return r
	}, fmt.Sprintf(format, a...))
}

func (s *Server) vlogf(format string, a ...any) {
	if s.cfg.Verbose {
		s.logf(format, a...)
	}
}

// ListenAndServe binds and serves until ctx is done, then lets the requests in
// progress finish: a report that was sent must not end in an error for its sender.
func (s *Server) ListenAndServe(ctx context.Context) error {
	addr := net.JoinHostPort(s.cfg.Host, strconv.Itoa(s.cfg.Port))
	srv := &http.Server{
		Addr:              addr,
		Handler:           s,
		ReadHeaderTimeout: 10 * time.Second, // Slowloris guard
		// Bound a slow client holding the body or the response. The body arrives
		// while the request waits for a slot or after that; the write deadline
		// starts at the same time and has to leave room for the backends too.
		ReadTimeout:  s.cfg.BackendTimeout + 20*time.Second,
		WriteTimeout: 2*s.cfg.BackendTimeout + 30*time.Second,
		IdleTimeout:  60 * time.Second,
	}
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", addr)
	if err != nil {
		return err
	}
	s.logStartup(ln.Addr().String())
	stopped := make(chan error, 1)
	stop := context.AfterFunc(ctx, func() {
		// No request can answer after its write deadline.
		grace, cancel := context.WithTimeout(context.Background(), srv.WriteTimeout)
		defer cancel()
		stopped <- srv.Shutdown(grace)
	})
	err = srv.Serve(ln)
	if stop() || !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return <-stopped
}

func (s *Server) logStartup(addr string) {
	if s.cfg.Token == "" {
		s.errf("WARNING: no GOZER_TOKEN configured — POST endpoints will refuse all " +
			"requests (503). Set GOZER_TOKEN or GOZER_TOKEN_FILE.")
	}
	cache := "off"
	switch s.cache.(type) {
	case nil:
	case *redisCache:
		cache = "redis"
	default:
		cache = "memory"
	}
	s.logf("listening on %s (timeout=%s, max_concurrent=%d, cache=%s ttl=%s, "+
		"razor_identity=%t, verbose=%t, auth=%t)",
		addr, s.cfg.BackendTimeout, s.cfg.MaxConcurrent, cache, s.cfg.CacheTTL,
		s.engine.HasRazorIdentity(), s.cfg.Verbose, s.cfg.Token != "")
	// Under verbose, dump the full resolved config (no secrets) so an operator
	// can confirm env/flag overrides took effect.
	s.vlogf("config: pyzor_home=%s razor_home=%s min_cf=%s dcc_servers=%q "+
		"pyzor_servers=%q razor_discovery=%q cache_size=%d redis=%t max_body=%dB",
		s.cfg.PyzorHome, s.cfg.RazorHome, s.cfg.MinCf, s.cfg.DCCServers,
		s.cfg.PyzorServers, s.cfg.RazorDiscovery, s.cfg.CacheSize,
		cache == "redis", s.cfg.MaxBody)
	s.logf("repo: %s", RepoURL)
}

// RepoURL is the project's source, logged at startup when log-stdout is on.
const RepoURL = "https://github.com/myguard-labs/gozer"

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/health":
		writeText(w, http.StatusOK, "ok")
	case r.Method == http.MethodGet && r.URL.Path == "/metrics":
		s.metrics.ServeHTTP(w, r)
	case r.Method == http.MethodPost && isBackendPath(r.URL.Path):
		s.handlePost(w, r)
	default:
		writeText(w, http.StatusNotFound, "not found")
	}
}

func isBackendPath(p string) bool {
	return p == "/check" || p == "/report" || p == "/revoke"
}

// maxWaiting bounds the requests that wait for a slot. They hold no body yet.
const maxWaiting = 1024

func (s *Server) handlePost(w http.ResponseWriter, r *http.Request) {
	// Auth: fail closed if no token is configured (503), reject a wrong/absent
	// token (401). The backend never runs unauthenticated.
	ok, configured := s.authed(r)
	if !configured {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "gozer token not configured"})
		return
	}
	if !ok {
		s.metrics.inc(&s.metrics.unauthorizedTotal)
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}

	path := r.URL.Path
	s.metrics.incPath(path)

	// Reject a declared length cheaply (no read yet) when it is over the body cap.
	if r.ContentLength > s.cfg.MaxBody {
		s.badBody(w, http.StatusRequestEntityTooLarge, "message too large")
		return
	}

	// Acquire a concurrency slot BEFORE buffering the (up to MaxBody) body, so a
	// burst of large uploads cannot hold unbounded goroutines/memory while never
	// consuming a slot. Each request opens razor/pyzor/DCC sockets downstream.
	if !s.acquire(r.Context()) {
		s.metrics.inc(&s.metrics.busyTotal)
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "busy"})
		s.errf("%s 503 busy (max_concurrent=%d reached)", path, s.cfg.MaxConcurrent)
		return
	}
	defer func() { <-s.sem }()

	msg, err := readBody(http.MaxBytesReader(w, r.Body, s.cfg.MaxBody), r.ContentLength)
	var tooLarge *http.MaxBytesError
	switch {
	case errors.As(err, &tooLarge):
		s.badBody(w, http.StatusRequestEntityTooLarge, "message too large")
		return
	case err != nil:
		s.badBody(w, http.StatusBadRequest, "read error")
		return
	case len(msg) == 0:
		s.badBody(w, http.StatusBadRequest, "empty message")
		return
	}
	t0 := time.Now()
	defer s.metrics.observeSince(t0)

	// /check is a cacheable idempotent query; /report and /revoke never cache and
	// invalidate any cached /check verdict for the same message.
	var body []byte
	cacheStatus := ""
	switch {
	case s.cache == nil:
		body, _ = s.dispatch(path, msg)
	case path == "/check":
		body, cacheStatus = s.cachedCheck(msg)
	default:
		body, _ = s.dispatch(path, msg)
		// The message's spam status just changed. This also keeps a check that is
		// still running from storing the old verdict afterwards.
		s.cache.Delete(sha256key(msg))
	}
	if cacheStatus == "hit" || cacheStatus == "coalesced" {
		w.Header().Set("X-DRP-Cache", cacheStatus)
	}
	writeRaw(w, http.StatusOK, "application/json", body)

	if path == "/check" {
		s.vlogf("/check %dB cache=%s %.1fms -> %s", len(msg), cacheStatus, msSince(t0), body) // high volume
	} else {
		// /report + /revoke are rare feedback actions — always log (audit trail).
		s.logf("%s %dB %.1fms -> %s", path, len(msg), msSince(t0), body)
	}
}

// badBody refuses a request because of its body.
func (s *Server) badBody(w http.ResponseWriter, code int, reason string) {
	s.metrics.inc(&s.metrics.errorTotal)
	writeJSON(w, code, map[string]string{"error": reason})
}

// readBody reads a body of the given length, or of any length if that is -1.
func readBody(r io.Reader, length int64) ([]byte, error) {
	if length < 0 {
		return io.ReadAll(r)
	}
	msg := make([]byte, length)
	_, err := io.ReadFull(r, msg)
	return msg, err
}

// cachedCheck answers a check from the cache or from the backends. Simultaneous
// checks of one message share one lookup, but never one from before a report.
func (s *Server) cachedCheck(msg []byte) (body []byte, status string) {
	key := sha256key(msg)
	hit, gen, found := s.cache.Local(key)
	if found {
		s.metrics.inc(&s.metrics.cacheHit)
		return hit, "hit"
	}
	flight := string(binary.BigEndian.AppendUint64([]byte(key), gen))
	result, shared := s.flights.Do(flight, func() flightResult {
		hit, t, found := s.cache.Get(key)
		if found {
			return flightResult{body: hit, fromCache: true}
		}
		s.metrics.inc(&s.metrics.cacheMiss)
		computed, cacheable := s.dispatch("/check", msg)
		if cacheable {
			s.cache.Put(key, computed, t)
		}
		return flightResult{body: computed}
	})
	switch {
	case shared:
		s.metrics.inc(&s.metrics.cacheCoalesced)
		return result.body, "coalesced"
	case result.fromCache:
		s.metrics.inc(&s.metrics.cacheHit)
		return result.body, "hit"
	}
	return result.body, "miss"
}

func (s *Server) acquire(ctx context.Context) bool {
	select {
	case s.sem <- struct{}{}:
		return true
	default:
	}
	defer s.waiting.Add(-1)
	if s.waiting.Add(1) > maxWaiting {
		return false
	}
	timer := time.NewTimer(s.cfg.BackendTimeout)
	defer timer.Stop()
	select {
	case s.sem <- struct{}{}:
		return true
	case <-timer.C:
	case <-ctx.Done():
	}
	return false
}

// dispatch runs the backend for path and marshals the verdict. It never lets a
// backend panic reach the caller: on panic it logs and returns safe defaults
// (the rspamd plugin must never see a 500).
func (s *Server) dispatch(path string, msg []byte) (body []byte, cacheable bool) {
	defer func() {
		if rec := recover(); rec != nil {
			s.errf("%s backend panic: %v", path, rec)
			body = defaultJSON(path)
			cacheable = false
		}
	}()
	var v any
	switch path {
	case "/check":
		v, cacheable = s.engine.Check(msg)
	case "/report":
		v = s.engine.Report(msg)
	case "/revoke":
		v = s.engine.Revoke(msg)
	}
	b, err := json.Marshal(v)
	if err != nil {
		return defaultJSON(path), false
	}
	return b, cacheable
}

func defaultJSON(path string) []byte {
	var b []byte
	if path == "/check" {
		b, _ = json.Marshal(DefaultVerdict())
	} else {
		b, _ = json.Marshal(DefaultReport())
	}
	return b
}

// authed validates the shared secret. configured is false when no token is set
// (caller returns 503); ok is the constant-time comparison result.
func (s *Server) authed(r *http.Request) (ok, configured bool) {
	if s.cfg.Token == "" {
		return false, false
	}
	presented := ""
	if scheme, t, ok := strings.Cut(r.Header.Get("Authorization"), " "); ok && strings.EqualFold(scheme, "Bearer") {
		presented = strings.TrimSpace(t)
	} else {
		presented = strings.TrimSpace(r.Header.Get("X-DRP-Token"))
	}
	return hmac.Equal([]byte(presented), []byte(s.cfg.Token)), true
}

// --- response helpers ---

func writeText(w http.ResponseWriter, code int, body string) {
	writeRaw(w, code, "text/plain", []byte(body))
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		b = []byte(`{"error":"internal"}`)
	}
	writeRaw(w, code, "application/json", b)
}

func writeRaw(w http.ResponseWriter, code int, ctype string, body []byte) {
	w.Header().Set("Content-Type", ctype)
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(code)
	_, _ = w.Write(body) // #nosec G705 -- application/json (or text/plain) API response, not an HTML/XSS sink
}

func sha256key(b []byte) string {
	sum := sha256.Sum256(b)
	return string(sum[:])
}

func msSince(t time.Time) float64 { return float64(time.Since(t).Microseconds()) / 1000 }
