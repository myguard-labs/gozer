package gozer

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// fakeEngine returns canned verdicts and counts calls, so HTTP-layer tests
// never touch the live razor/pyzor networks.
type fakeEngine struct {
	checks    atomic.Int32
	reports   atomic.Int32
	revokes   atomic.Int32
	panicOn   string
	delay     time.Duration
	unhealthy bool
}

type overlapEngine struct {
	fakeEngine
	started chan struct{}
	release chan struct{}
}

func (e *overlapEngine) Check(msg []byte) (Verdict, bool) {
	if e.checks.Add(1) == 1 {
		close(e.started)
		<-e.release
	}
	n := 7
	return Verdict{
		DCC:   DCCResult{Action: "reject", Bulk: &n},
		Razor: RazorResult{Hit: true},
		Pyzor: PyzorResult{Count: 3},
	}, true
}

func (f *fakeEngine) Check(msg []byte) (Verdict, bool) {
	f.checks.Add(1)
	if f.delay > 0 {
		time.Sleep(f.delay)
	}
	if f.panicOn == "/check" {
		panic("boom")
	}
	n := 7
	return Verdict{
		DCC:   DCCResult{Action: "reject", Bulk: &n},
		Razor: RazorResult{Hit: true},
		Pyzor: PyzorResult{Count: 3, WL: 0},
	}, !f.unhealthy
}

func (f *fakeEngine) Report(msg []byte) ReportResult {
	f.reports.Add(1)
	tru := true
	return ReportResult{DCC: &tru, Razor: true, Pyzor: true}
}

func (f *fakeEngine) Revoke(msg []byte) ReportResult {
	f.revokes.Add(1)
	return ReportResult{Razor: true, Pyzor: false} // DCC nil
}

func (f *fakeEngine) calls() int32 { return f.checks.Load() + f.reports.Load() + f.revokes.Load() }

func (f *fakeEngine) HasRazorIdentity() bool { return true }

func testServer(t *testing.T, token string, engine Engine, cache Cache) *httptest.Server {
	t.Helper()
	cfg := &Config{Token: token, MaxConcurrent: 4, BackendTimeout: 2 * time.Second, MaxBody: 1024}
	srv := httptest.NewServer(NewServerWithEngine(cfg, engine, cache))
	t.Cleanup(srv.Close)
	return srv
}

func post(t *testing.T, base, path, token, body string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, base+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func TestHealth(t *testing.T) {
	srv := testServer(t, "tok", &fakeEngine{}, nil)
	resp, err := http.Get(srv.URL + "/health")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || string(b) != "ok" {
		t.Errorf("health: %d %q", resp.StatusCode, b)
	}
}

func TestUnknownPaths404(t *testing.T) {
	srv := testServer(t, "tok", &fakeEngine{}, nil)
	resp, _ := http.Get(srv.URL + "/nope")
	resp.Body.Close()
	if resp.StatusCode != 404 {
		t.Errorf("GET /nope: %d", resp.StatusCode)
	}
	resp = post(t, srv.URL, "/nope", "tok", "x")
	resp.Body.Close()
	if resp.StatusCode != 404 {
		t.Errorf("POST /nope: %d", resp.StatusCode)
	}
}

func TestAuthFailClosed(t *testing.T) {
	// no token configured -> 503
	srv := testServer(t, "", &fakeEngine{}, nil)
	resp := post(t, srv.URL, "/check", "anything", "msg")
	resp.Body.Close()
	if resp.StatusCode != 503 {
		t.Errorf("no token configured should 503, got %d", resp.StatusCode)
	}
}

func TestAuthWrongAndRight(t *testing.T) {
	eng := &fakeEngine{}
	srv := testServer(t, "secret", eng, nil)

	resp := post(t, srv.URL, "/check", "wrong", "msg")
	resp.Body.Close()
	if resp.StatusCode != 401 {
		t.Errorf("wrong token should 401, got %d", resp.StatusCode)
	}

	resp = post(t, srv.URL, "/check", "secret", "msg")
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("right token should 200, got %d", resp.StatusCode)
	}
	var v Verdict
	if err := json.NewDecoder(resp.Body).Decode(&v); err != nil {
		t.Fatal(err)
	}
	if v.DCC.Action != "reject" || !v.Razor.Hit || v.Pyzor.Count != 3 {
		t.Errorf("verdict mismatch: %+v", v)
	}
}

func TestXDRPTokenHeader(t *testing.T) {
	srv := testServer(t, "secret", &fakeEngine{}, nil)
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/check", strings.NewReader("msg"))
	req.Header.Set("X-DRP-Token", "secret")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Errorf("X-DRP-Token auth should 200, got %d", resp.StatusCode)
	}
}

func TestBodyLimits(t *testing.T) {
	eng := &fakeEngine{}
	srv := testServer(t, "tok", eng, nil) // MaxBody 1024
	for _, tc := range []struct {
		name    string
		size    int
		chunked bool
		want    int
	}{
		{"empty", 0, false, 400},
		{"empty chunked", 0, true, 400},
		{"one byte", 1, false, 200},
		{"chunked", 700, true, 200},
		{"at the limit", 1024, false, 200},
		{"at the limit chunked", 1024, true, 200},
		{"over the limit", 1025, false, 413},
		{"over the limit chunked", 1025, true, 413},
	} {
		var body io.Reader = strings.NewReader(strings.Repeat("x", tc.size))
		if tc.chunked {
			body = io.MultiReader(body) // hides the length
		}
		req, _ := http.NewRequest(http.MethodPost, srv.URL+"/check", body)
		req.Header.Set("Authorization", "Bearer tok")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		resp.Body.Close()
		if resp.StatusCode != tc.want {
			t.Errorf("%s: status %d, want %d", tc.name, resp.StatusCode, tc.want)
		}
	}
	if n := eng.checks.Load(); n != 4 {
		t.Errorf("%d checks reached the backends, want 4", n)
	}
}

// A huge declared length is refused before anything is allocated for it.
func TestHugeDeclaredLength(t *testing.T) {
	s := NewServerWithEngine(&Config{Token: "tok", MaxBody: 1024}, &fakeEngine{}, nil)
	req := httptest.NewRequest(http.MethodPost, "/check", strings.NewReader("x"))
	req.ContentLength = 1 << 60
	req.Header.Set("X-DRP-Token", "tok")
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	if rec.Code != 413 {
		t.Errorf("status %d", rec.Code)
	}
}

func TestBodyShorterThanDeclared(t *testing.T) {
	eng := &fakeEngine{}
	srv := testServer(t, "tok", eng, nil)
	conn, err := net.Dial("tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	fmt.Fprint(conn, "POST /report HTTP/1.1\r\nHost: x\r\nX-DRP-Token: tok\r\nContent-Length: 10\r\n\r\nhalf")
	_ = conn.(*net.TCPConn).CloseWrite()
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 400 || eng.reports.Load() != 0 {
		t.Errorf("half a message: status %d, %d reports", resp.StatusCode, eng.reports.Load())
	}
}

func TestAuthorizationSchemeIgnoresCase(t *testing.T) {
	srv := testServer(t, "secret", &fakeEngine{}, nil)
	for auth, want := range map[string]int{
		"bearer secret": 200, "BEARER  secret": 200, "Basic secret": 401, "secret": 401, "Bearer": 401, "Bearer ": 401,
	} {
		req, _ := http.NewRequest(http.MethodPost, srv.URL+"/check", strings.NewReader("msg"))
		req.Header.Set("Authorization", auth)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != want {
			t.Errorf("%q: status %d, want %d", auth, resp.StatusCode, want)
		}
	}
}

func TestUnauthorizedIsCounted(t *testing.T) {
	s := NewServerWithEngine(&Config{Token: "a", MaxBody: 10}, &fakeEngine{}, nil)
	s.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/check", strings.NewReader("x")))
	if n := s.metrics.unauthorizedTotal; n != 1 {
		t.Errorf("unauthorizedTotal = %d", n)
	}
}

// A full server answers 503 after the budget, or at once when the client is gone or
// too many are waiting already.
func TestAcquire(t *testing.T) {
	s := NewServerWithEngine(&Config{MaxConcurrent: 1, BackendTimeout: 50 * time.Millisecond}, &fakeEngine{}, nil)
	if !s.acquire(context.Background()) {
		t.Fatal("no slot on an idle server")
	}
	start := time.Now()
	if s.acquire(context.Background()) || time.Since(start) < 50*time.Millisecond {
		t.Errorf("full server: gave up after %s", time.Since(start))
	}
	s.cfg.BackendTimeout = time.Hour
	gone, cancel := context.WithCancel(context.Background())
	cancel()
	if s.acquire(gone) {
		t.Error("got a slot for a client that left")
	}
	s.waiting.Store(maxWaiting)
	if s.acquire(context.Background()) {
		t.Error("got a slot past the queue limit")
	}
	s.waiting.Store(0)
	go func() { time.Sleep(20 * time.Millisecond); <-s.sem }()
	if !s.acquire(context.Background()) {
		t.Error("no slot after one came free")
	}
	if n := s.waiting.Load(); n != 0 {
		t.Errorf("%d requests still counted as waiting", n)
	}
}

func TestLogLineStaysOneLine(t *testing.T) {
	got := logLine("server said %q and %s", "a", "x\r\n[gozer] forged\x1b[2J\u2028\u0085é")
	if got != `server said "a" and x  [gozer] forged [2J  é` {
		t.Errorf("%q", got)
	}
}

// Stopping lets a report in progress finish and refuses new connections.
func TestGracefulStop(t *testing.T) {
	port := freePort(t)
	eng := &overlapEngine{started: make(chan struct{}), release: make(chan struct{})}
	s := NewServerWithEngine(&Config{Host: "127.0.0.1", Port: port, Token: "tok", MaxBody: 100, BackendTimeout: 5 * time.Second}, eng, nil)
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	served := make(chan error, 1)
	go func() { served <- s.ListenAndServe(ctx) }()
	base := "http://127.0.0.1:" + strconv.Itoa(port)
	waitUp(t, base)

	status := make(chan int, 1)
	go func() {
		req, _ := http.NewRequest(http.MethodPost, base+"/check", strings.NewReader("m"))
		req.Header.Set("X-DRP-Token", "tok")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			status <- 0
			return
		}
		resp.Body.Close()
		status <- resp.StatusCode
	}()
	<-eng.started
	stop()
	select {
	case err := <-served:
		t.Fatalf("stopped during a request: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	close(eng.release)
	if got := <-status; got != 200 {
		t.Errorf("request in progress: status %d", got)
	}
	if err := <-served; err != nil {
		t.Errorf("stop: %v", err)
	}
}

// A report whose body still arrives when gozer is stopped is sent and answered.
func TestStopDuringUpload(t *testing.T) {
	port := freePort(t)
	s := NewServerWithEngine(&Config{Host: "127.0.0.1", Port: port, Token: "tok", MaxBody: 100, BackendTimeout: 50 * time.Millisecond}, &fakeEngine{}, nil)
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	served := make(chan error, 1)
	go func() { served <- s.ListenAndServe(ctx) }()
	waitUp(t, "http://127.0.0.1:"+strconv.Itoa(port))

	conn, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	// The server asks for the body once the handler reads it.
	_, _ = io.WriteString(conn, "POST /report HTTP/1.1\r\nHost: x\r\nX-DRP-Token: tok\r\nContent-Length: 2\r\nExpect: 100-continue\r\n\r\n")
	r := bufio.NewReader(conn)
	if line, err := r.ReadString('\n'); err != nil || !strings.Contains(line, " 100 ") {
		t.Fatalf("no request for the body: %q, %v", line, err)
	}
	_, _ = r.ReadString('\n')
	stop()
	select {
	case err := <-served:
		t.Fatalf("stopped during an upload: %v", err)
	case <-time.After(2500 * time.Millisecond): // far more than the backends may take
	}
	_, _ = io.WriteString(conn, "m\n")
	resp, err := http.ReadResponse(r, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Errorf("report: status %d", resp.StatusCode)
	}
	if err := <-served; err != nil {
		t.Errorf("stop: %v", err)
	}
}

func TestListenError(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	s := NewServerWithEngine(&Config{Host: "127.0.0.1", Port: ln.Addr().(*net.TCPAddr).Port}, &fakeEngine{}, nil)
	if err := s.ListenAndServe(context.Background()); err == nil {
		t.Error("no error for a port in use")
	}
}

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

func waitUp(t *testing.T, base string) {
	t.Helper()
	for range 200 {
		if resp, err := http.Get(base + "/health"); err == nil {
			resp.Body.Close()
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("the server does not answer")
}

func TestCheckCache(t *testing.T) {
	eng := &fakeEngine{}
	cache := newMemCache(8, time.Minute)
	srv := testServer(t, "tok", eng, cache)

	resp := post(t, srv.URL, "/check", "tok", "same-body")
	if h := resp.Header.Get("X-DRP-Cache"); h != "" {
		t.Errorf("first call should be a miss, got X-DRP-Cache=%q", h)
	}
	resp.Body.Close()

	resp = post(t, srv.URL, "/check", "tok", "same-body")
	if h := resp.Header.Get("X-DRP-Cache"); h != "hit" {
		t.Errorf("second call should be a hit, got %q", h)
	}
	resp.Body.Close()

	if got := eng.checks.Load(); got != 1 {
		t.Errorf("engine should run once (cached), ran %d times", got)
	}
}

func TestCheckCacheCoalescesConcurrentMisses(t *testing.T) {
	eng := &overlapEngine{started: make(chan struct{}), release: make(chan struct{})}
	cfg := &Config{Token: "tok", MaxConcurrent: 12, BackendTimeout: 2 * time.Second, MaxBody: 1024}
	s := NewServerWithEngine(cfg, eng, newMemCache(8, time.Minute))
	check := func() string {
		req := httptest.NewRequest(http.MethodPost, "/check", strings.NewReader("same-body"))
		req.Header.Set("Authorization", "Bearer tok")
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, req)
		return rec.Header().Get("X-DRP-Cache")
	}
	const requests = 12
	status := make(chan string, requests)
	go func() { status <- check() }()
	<-eng.started // the first one is at the backends
	for range requests - 1 {
		go func() { status <- check() }()
	}
	for deadline := time.Now().Add(5 * time.Second); len(s.sem) < requests; {
		if time.Now().After(deadline) {
			t.Fatal("not every request is in")
		}
		time.Sleep(time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond) // from its slot to the shared flight
	close(eng.release)
	got := map[string]int{}
	for range requests {
		got[<-status]++
	}
	if got[""] != 1 || got["coalesced"] != requests-1 || eng.checks.Load() != 1 {
		t.Errorf("answers %v after %d checks, want 1 miss and %d coalesced", got, eng.checks.Load(), requests-1)
	}
}

// pausingCache stops in Put, between the check and its storing.
type pausingCache struct {
	*memCache
	storing chan struct{}
	resume  chan struct{}
	paused  atomic.Bool
}

func (c *pausingCache) Put(key string, val []byte, t ticket) {
	if c.paused.CompareAndSwap(false, true) {
		close(c.storing)
		<-c.resume
	}
	c.memCache.Put(key, val, t)
}

// The report arrives when the check is done but its verdict is not stored yet.
func TestFeedbackDuringStoreWins(t *testing.T) {
	eng := &fakeEngine{}
	cache := &pausingCache{memCache: newMemCache(8, time.Minute), storing: make(chan struct{}), resume: make(chan struct{})}
	srv := testServer(t, "tok", eng, cache)
	done := make(chan struct{})
	go func() {
		defer close(done)
		req, _ := http.NewRequest(http.MethodPost, srv.URL+"/check", strings.NewReader("same-body"))
		req.Header.Set("Authorization", "Bearer tok")
		if resp, err := http.DefaultClient.Do(req); err == nil {
			resp.Body.Close()
		}
	}()
	<-cache.storing
	post(t, srv.URL, "/report", "tok", "same-body").Body.Close()
	// This one must not join the check from before the report either.
	resp := post(t, srv.URL, "/check", "tok", "same-body")
	resp.Body.Close()
	if h := resp.Header.Get("X-DRP-Cache"); h != "" || eng.checks.Load() != 2 {
		t.Errorf("check after the report: cache %q, %d checks", h, eng.checks.Load())
	}
	close(cache.resume)
	<-done
}

func TestCheckDoesNotCacheDegradedVerdict(t *testing.T) {
	eng := &fakeEngine{unhealthy: true}
	cache := newMemCache(8, time.Minute)
	srv := testServer(t, "tok", eng, cache)

	for range 2 {
		resp := post(t, srv.URL, "/check", "tok", "same-body")
		resp.Body.Close()
	}
	if got := eng.checks.Load(); got != 2 {
		t.Errorf("degraded verdict must be retried, engine ran %d times", got)
	}
}

func TestFeedbackOverlappingCheckDoesNotRepopulateCache(t *testing.T) {
	eng := &overlapEngine{started: make(chan struct{}), release: make(chan struct{})}
	cache := newMemCache(8, time.Minute)
	srv := testServer(t, "tok", eng, cache)

	done := make(chan error, 1)
	go func() {
		req, _ := http.NewRequest(http.MethodPost, srv.URL+"/check", strings.NewReader("same-body"))
		req.Header.Set("Authorization", "Bearer tok")
		resp, err := http.DefaultClient.Do(req)
		if err == nil {
			resp.Body.Close()
		}
		done <- err
	}()
	<-eng.started

	report := post(t, srv.URL, "/report", "tok", "same-body")
	report.Body.Close()
	close(eng.release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}

	resp := post(t, srv.URL, "/check", "tok", "same-body")
	resp.Body.Close()
	if got := eng.checks.Load(); got != 2 {
		t.Errorf("overlapping pre-feedback verdict was cached; checks=%d", got)
	}
}

func TestReportNotCached(t *testing.T) {
	eng := &fakeEngine{}
	cache := newMemCache(8, time.Minute)
	srv := testServer(t, "tok", eng, cache)

	for i := 0; i < 2; i++ {
		resp := post(t, srv.URL, "/report", "tok", "body")
		resp.Body.Close()
	}
	if got := eng.reports.Load(); got != 2 {
		t.Errorf("report must never be cached, engine ran %d times", got)
	}
}

func TestRevokeDCCNull(t *testing.T) {
	srv := testServer(t, "tok", &fakeEngine{}, nil)
	resp := post(t, srv.URL, "/revoke", "tok", "body")
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if !strings.Contains(string(b), `"dcc":null`) {
		t.Errorf("revoke dcc should be null, got %s", b)
	}
}

func TestFailOpenOnPanic(t *testing.T) {
	srv := testServer(t, "tok", &fakeEngine{panicOn: "/check"}, nil)
	resp := post(t, srv.URL, "/check", "tok", "msg")
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("panic must fail open with 200, got %d", resp.StatusCode)
	}
	var v Verdict
	if err := json.NewDecoder(resp.Body).Decode(&v); err != nil {
		t.Fatal(err)
	}
	if v.DCC.Action != "unknown" || v.Razor.Hit {
		t.Errorf("fail-open verdict should be safe defaults, got %+v", v)
	}
}
