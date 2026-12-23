package gozer

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var hex40 = regexp.MustCompile(`^[0-9a-f]{40}$`)

func TestPyzorRegisterGenerates(t *testing.T) {
	home := t.TempDir()
	path, acc, generated, err := PyzorRegister(home, "h.example:24441", "alice", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if !generated {
		t.Fatal("expected generated=true when key empty")
	}
	if !hex40.MatchString(acc.Salt) || !hex40.MatchString(acc.Key) {
		t.Fatalf("salt/key not 40-hex: %q,%q", acc.Salt, acc.Key)
	}
	if path != filepath.Join(home, "accounts") {
		t.Fatalf("path = %s", path)
	}
	data, _ := os.ReadFile(path)
	if !strings.Contains(string(data), "h.example : 24441 : alice :") {
		t.Fatalf("accounts entry missing: %q", data)
	}
}

func TestPyzorRegisterSplitsCombinedKey(t *testing.T) {
	home := t.TempDir()
	_, acc, generated, err := PyzorRegister(home, "h.example:24441", "alice", "ssss,kkkk", "")
	if err != nil {
		t.Fatal(err)
	}
	if generated {
		t.Fatal("expected generated=false when key supplied")
	}
	if acc.Salt != "ssss" || acc.Key != "kkkk" {
		t.Fatalf("combined salt,key not split: %+v", acc)
	}
}

func TestPyzorRegisterServers(t *testing.T) {
	home := t.TempDir()
	if err := os.WriteFile(filepath.Join(home, "servers"), []byte("own.example:1234\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	register := func(home, servers string) (string, error) {
		path, _, _, err := PyzorRegister(home, servers, "alice", "aa,bb", "cc")
		if err != nil {
			return "", err
		}
		data, err := os.ReadFile(path)
		return string(data), err
	}
	if got, err := register(home, ""); err != nil || got != "own.example : 1234 : alice : cc,bb\n" {
		t.Errorf("with a servers file: %q, %v", got, err)
	}
	if got, err := register(t.TempDir(), ""); err != nil || !strings.HasPrefix(got, "public.pyzor.org : 24441 : alice") {
		t.Errorf("without: %q, %v", got, err)
	}
	if got, err := register(t.TempDir(), "h.example:x"); err == nil {
		t.Errorf("bad port: %q", got)
	}
}

func TestPyzorRegisterRequiresUser(t *testing.T) {
	if _, _, _, err := PyzorRegister(t.TempDir(), "", "", "", ""); err == nil {
		t.Fatal("expected error for empty user")
	}
}

func TestDCCRegister(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ids")
	if err := DCCRegister(path, 40000, "pw"); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(path)
	if !strings.Contains(string(data), "40000 pw") {
		t.Fatalf("ids entry missing: %q", data)
	}
	// Anonymous id is rejected by the gdcc validator.
	if err := DCCRegister(path, 1, "x"); err == nil {
		t.Fatal("expected error for anonymous id")
	}
}
