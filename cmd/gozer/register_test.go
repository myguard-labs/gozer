package main

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// captureStdout runs fn with os.Stdout redirected to a pipe and returns what it
// wrote. The register handlers print directly to os.Stdout.
func captureStdout(t *testing.T, fn func() int) (int, string) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	orig := os.Stdout
	os.Stdout = w
	rc := fn()
	_ = w.Close()
	os.Stdout = orig
	out, _ := io.ReadAll(r)
	return rc, string(out)
}

func TestPyzorRegisterCLI(t *testing.T) {
	home := t.TempDir()
	rc, out := captureStdout(t, func() int {
		return run([]string{"pyzor-register", "--user", "alice", "--home", home, "--servers", "h.example:24441"})
	})
	if rc != 0 {
		t.Fatalf("rc=%d out=%q", rc, out)
	}
	for _, want := range []string{"saved account to", "GYZOR_USER=alice", "GYZOR_KEY=", "GYZOR_SALT="} {
		if !strings.Contains(out, want) {
			t.Fatalf("stdout missing %q: %q", want, out)
		}
	}
	if _, err := os.Stat(filepath.Join(home, "accounts")); err != nil {
		t.Fatalf("accounts file not written: %v", err)
	}
}

func TestPyzorRegisterCLIRequiresUser(t *testing.T) {
	if rc := run([]string{"pyzor-register", "--home", t.TempDir()}); rc != 2 {
		t.Errorf("missing --user should exit 2, got %d", rc)
	}
}

func TestDCCRegisterCLI(t *testing.T) {
	ids := filepath.Join(t.TempDir(), "ids")
	rc, out := captureStdout(t, func() int {
		return run([]string{"dcc-register", "--client-id", "40000", "--passwd", "s3cret", "--out", ids})
	})
	if rc != 0 {
		t.Fatalf("rc=%d out=%q", rc, out)
	}
	for _, want := range []string{"saved client-id 40000", "DCC_CLIENT_ID=40000"} {
		if !strings.Contains(out, want) {
			t.Fatalf("stdout missing %q: %q", want, out)
		}
	}
	if strings.Contains(out, "s3cret") {
		t.Errorf("stdout shows the password: %q", out)
	}
	data, _ := os.ReadFile(ids)
	if !strings.Contains(string(data), "40000 s3cret") {
		t.Fatalf("ids entry missing: %q", data)
	}
}

func TestDCCRegisterCLIValidation(t *testing.T) {
	t.Setenv("DCC_CLIENT_ID", "")
	t.Setenv("DCC_CLIENT_PASSWD", "")
	t.Setenv("DCC_CLIENT_PASSWD_FILE", "")
	ids := filepath.Join(t.TempDir(), "ids")
	// Anonymous/missing id and missing password are usage errors.
	if rc := run([]string{"dcc-register", "--passwd", "p", "--out", ids}); rc != 2 {
		t.Errorf("missing id should exit 2, got %d", rc)
	}
	if rc := run([]string{"dcc-register", "--client-id", "40000", "--out", ids}); rc != 2 {
		t.Errorf("missing passwd should exit 2, got %d", rc)
	}
	// 40000 in the lower 32 bits must not end up as that account.
	for _, id := range []string{"4295007296", "4294967296", "1", "-1", "x"} {
		if rc := run([]string{"dcc-register", "--client-id", id, "--passwd", "p", "--out", ids}); rc != 2 {
			t.Errorf("id %s should exit 2, got %d", id, rc)
		}
	}
	if _, err := os.Stat(ids); !os.IsNotExist(err) {
		t.Errorf("a refused id was written: %v", err)
	}
}
