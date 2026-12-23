package gozer

import (
	"bytes"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestEnvOrFile(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "secret")
	if err := os.WriteFile(f, []byte("  from-file\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Setenv("FOO_FILE", f)
	t.Setenv("FOO", "from-env")
	if got := envOrFile("FOO"); got != "from-file" {
		t.Errorf("_FILE should win: got %q", got)
	}

	t.Setenv("FOO_FILE", "")
	if got := envOrFile("FOO"); got != "from-env" {
		t.Errorf("env fallback: got %q", got)
	}
}

func TestEnvOrFileUnreadable(t *testing.T) {
	logged := captureLog(t)
	t.Setenv("FOO_FILE", filepath.Join(t.TempDir(), "missing"))
	t.Setenv("FOO", "from-env")
	if got := envOrFile("FOO"); got != "from-env" {
		t.Errorf("got %q", got)
	}
	if !strings.Contains(logged.String(), "FOO_FILE") {
		t.Errorf("no warning: %q", logged)
	}
}

func captureLog(t *testing.T) *bytes.Buffer {
	var b bytes.Buffer
	log.SetOutput(&b)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	return &b
}

func TestLoadRazorIdentity(t *testing.T) {
	clearEnv(t)
	for _, tc := range []struct {
		name, file, envUser, envPass string
		user, pass, warning          string
	}{
		{"file", "user=file-u\npass=file-p\n", "", "", "file-u", "file-p", ""},
		{"environment wins", "user=file-u\npass=file-p\n", "env-u", "env-p", "env-u", "env-p", ""},
		{"half an environment", "user=file-u\npass=file-p\n", "env-u", "", "file-u", "file-p", ""},
		{"no file", "", "", "", "", "", ""},
		{"half a file", "user=file-u\n", "", "", "", "", "no user and pass"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logged := captureLog(t)
			dir := t.TempDir()
			if tc.file != "" {
				if err := os.WriteFile(filepath.Join(dir, IdentityFile), []byte(tc.file), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			t.Setenv("RAZOR_USER", tc.envUser)
			t.Setenv("RAZOR_PASS", tc.envPass)
			c := &Config{RazorHome: dir}
			c.LoadRazorIdentity()
			if c.RazorUser != tc.user || c.RazorPass != tc.pass {
				t.Errorf("got %q/%q", c.RazorUser, c.RazorPass)
			}
			if tc.warning == "" && logged.Len() > 0 || !strings.Contains(logged.String(), tc.warning) {
				t.Errorf("log: %q", logged)
			}
		})
	}
}

func TestEnvDur(t *testing.T) {
	for in, want := range map[string]time.Duration{
		"2.5": 2500 * time.Millisecond, "": 6 * time.Second, "0": 0, "-1": -time.Second,
		"1500ms": 1500 * time.Millisecond, "2m": 2 * time.Minute,
	} {
		logged := captureLog(t)
		t.Setenv("T", in)
		if got := envDur("T", 6); got != want || logged.Len() > 0 {
			t.Errorf("%q: got %s, log %q", in, got, logged)
		}
	}
	for _, in := range []string{"six", "1e10", "-1e300", "NaN", "Inf"} {
		logged := captureLog(t)
		t.Setenv("T", in)
		if got := envDur("T", 6); got != 6*time.Second || !strings.Contains(logged.String(), "invalid T=") {
			t.Errorf("%q: got %s, log %q", in, got, logged)
		}
	}
}

func TestEnvNumbers(t *testing.T) {
	logged := captureLog(t)
	t.Setenv("N", "4294967296")
	if got := envUint32("N", 7); got != 7 {
		t.Errorf("33 bits: %d", got)
	}
	t.Setenv("N", "4294967295")
	if got := envUint32("N", 7); got != 4294967295 {
		t.Errorf("32 bits: %d", got)
	}
	t.Setenv("N", "80x")
	if got := envInt("N", 7); got != 7 || strings.Count(logged.String(), "invalid N=") != 2 {
		t.Errorf("80x: %d, log %q", got, logged)
	}
}

func TestSanitizeCapsBackendTimeout(t *testing.T) {
	c := &Config{Port: 1, MaxConcurrent: 1, BackendTimeout: 1<<63 - 1}
	c.sanitize()
	if c.BackendTimeout != maxBackendTimeout {
		t.Errorf("BackendTimeout = %s", c.BackendTimeout)
	}
}

// clearEnv hides the operator's own settings from the tests.
func clearEnv(t *testing.T) {
	t.Helper()
	for _, e := range os.Environ() {
		name, _, _ := strings.Cut(e, "=")
		for _, prefix := range []string{"GOZER_", "GYZOR_", "GAZOR_", "RAZOR", "PYZOR", "DCC_"} {
			if strings.HasPrefix(name, prefix) {
				t.Setenv(name, "")
			}
		}
	}
}

func TestLoadConfigDefaults(t *testing.T) {
	clearEnv(t)
	c := LoadConfig()
	if c.Host != "0.0.0.0" || c.Port != 8077 {
		t.Errorf("host/port: %s:%d", c.Host, c.Port)
	}
	if c.BackendTimeout != 6*time.Second || c.MaxConcurrent != runtime.NumCPU() {
		t.Errorf("timeout/concurrency: %s/%d (want concurrency=%d)", c.BackendTimeout, c.MaxConcurrent, runtime.NumCPU())
	}
	if c.CacheTTL != 300*time.Second || c.MinCf != "ac" {
		t.Errorf("cache/mincf: %s/%s", c.CacheTTL, c.MinCf)
	}
	if c.DCCServers != "" || c.DCCClientID != 0 || c.DCCClientPass != "" {
		t.Errorf("dcc defaults: %q/%d/%q", c.DCCServers, c.DCCClientID, c.DCCClientPass)
	}
}
