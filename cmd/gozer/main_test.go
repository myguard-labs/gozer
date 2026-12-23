package main

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/myguard-labs/gozer/internal/gozer"
)

// captureStderr runs a gozer command and returns its exit code and error output.
func captureStderr(t *testing.T, args ...string) (int, string) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	orig := os.Stderr
	os.Stderr = w
	defer func() { os.Stderr = orig }()
	text := make(chan string)
	go func() { b, _ := io.ReadAll(r); text <- string(b) }()
	rc := run(args)
	_ = w.Close()
	return rc, <-text
}

func TestRunRouting(t *testing.T) {
	for want, args := range map[int][][]string{
		0: {{"version"}, {"--version"}, {"--help"}, {"serve", "-h"}, {"health", "--help"}, {"dcc-register", "-h"}},
		2: {
			{"bogus"}, {"razor-register", "--nope"}, {"serve", "stray", "--port", "9000"}, {"health", "stray"},
			{"stats", "--nope"}, {"pyzor-register", "--user", "a", "stray"}, {"serve", "--dcc-servers", "a:typo"},
			{"serve", "--pyzor-servers", "a:0"},
		},
	} {
		for _, a := range args {
			if rc, text := captureStderr(t, a...); rc != want {
				t.Errorf("%v: exit %d, want %d\n%s", a, rc, want, text)
			}
		}
	}
}

func TestUsageHidesSecrets(t *testing.T) {
	file := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(file, []byte("XYZZY-file\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GOZER_TOKEN_FILE", file)
	t.Setenv("DCC_CLIENT_PASSWD", "XYZZY-dcc")
	t.Setenv("GYZOR_KEY", "XYZZY-pyzor")
	t.Setenv("GOZER_REDIS_URL", "redis://:XYZZY@h/")
	for _, args := range [][]string{{"serve", "--help"}, {"serve", "--nope"}, {"dcc-register", "-h"}, {"pyzor-register", "-h"}} {
		_, text := captureStderr(t, args...)
		if !strings.Contains(text, "Usage of") || strings.Contains(text, "XYZZY") {
			t.Errorf("%v shows a secret or no usage:\n%s", args, text)
		}
	}
}

func TestProbeAddr(t *testing.T) {
	for host, want := range map[string]string{
		"": "127.0.0.1:80", "0.0.0.0": "127.0.0.1:80", "::": "[::1]:80", "::1": "[::1]:80", "10.0.0.1": "10.0.0.1:80", "h": "h:80",
	} {
		if got := probeAddr(host, 80); got != want {
			t.Errorf("%q: %q, want %q", host, got, want)
		}
	}
}

func TestProbes(t *testing.T) {
	var status atomic.Int32
	status.Store(http.StatusOK)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(int(status.Load()))
		_, _ = io.WriteString(w, "answer of "+r.URL.Path)
	}))
	defer srv.Close()
	host, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	t.Setenv("GOZER_HOST", host)
	t.Setenv("GOZER_PORT", "1")
	probe := func(name string) (int, string) {
		return captureStdout(t, func() int { return run([]string{name, "--port", port}) })
	}
	if rc, out := probe("stats"); rc != 0 || out != "answer of /metrics" {
		t.Errorf("stats: %d %q", rc, out)
	}
	if rc, out := probe("health"); rc != 0 || out != "" {
		t.Errorf("health: %d %q", rc, out)
	}
	status.Store(http.StatusServiceUnavailable)
	for _, name := range []string{"stats", "health"} {
		if rc, _ := probe(name); rc != 1 {
			t.Errorf("%s of a failing server: exit %d", name, rc)
		}
	}
	srv.Close()
	if rc, _ := probe("health"); rc != 1 {
		t.Errorf("health without a server: exit %d", rc)
	}
}

// TestServe runs the real command: the flags win over the environment, the razor
// identity comes from --razor-home, and SIGTERM ends it cleanly.
func TestServe(t *testing.T) {
	envHome, home := t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(home, gozer.IdentityFile), []byte("user=u\npass=p\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, value := range map[string]string{
		"RAZORHOME": envHome, "RAZOR_USER": "", "RAZOR_USER_FILE": "", "RAZOR_PASS": "", "RAZOR_PASS_FILE": "",
		"GOZER_TOKEN": "from-env", "GOZER_TOKEN_FILE": "", "GOZER_REDIS_URL": "", "GOZER_PORT": "1", "PYZOR_HOME": envHome,
	} {
		t.Setenv(name, value)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	base := "http://127.0.0.1:" + strconv.Itoa(port)
	// If serve fails to start, the signal below must not end the test run.
	guard := make(chan os.Signal, 1)
	signal.Notify(guard, syscall.SIGTERM)
	defer signal.Stop(guard)
	done := make(chan struct{})
	defer func() { <-done }()
	go func() {
		defer close(done)
		defer func() { _ = syscall.Kill(os.Getpid(), syscall.SIGTERM) }()
		for range 500 {
			if resp, err := http.Get(base + "/health"); err == nil {
				resp.Body.Close()
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		for token, want := range map[string]int{"from-env": 401, "from-flag": 400} {
			req, _ := http.NewRequest(http.MethodPost, base+"/check", nil)
			req.Header.Set("Authorization", "Bearer "+token)
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Error(err)
				return
			}
			resp.Body.Close()
			if resp.StatusCode != want {
				t.Errorf("token %s: status %d, want %d", token, resp.StatusCode, want)
			}
		}
	}()
	rc, text := captureStderr(t, "serve", "--host", "127.0.0.1", "--port", strconv.Itoa(port), "--token", " from-flag ", "--razor-home", home)
	if rc != 0 {
		t.Errorf("exit %d after SIGTERM", rc)
	}
	if !strings.Contains(text, "razor_identity=true") || strings.Contains(text, "from-flag") {
		t.Errorf("startup log:\n%s", text)
	}
}
