package razor

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unicode"
)

// DefaultHomeDirName is the conventional Razor2 home directory under $HOME.
const DefaultHomeDirName = ".razor"

// ResolveHome returns the Razor2 home directory using razor's resolution order:
// the explicit flagHome → $RAZOR_HOME → ~/.razor.
func ResolveHome(flagHome string) string {
	if flagHome != "" {
		return flagHome
	}
	if h := os.Getenv("RAZOR_HOME"); h != "" {
		return h
	}
	if h, err := os.UserHomeDir(); err == nil {
		return filepath.Join(h, DefaultHomeDirName)
	}
	return DefaultHomeDirName
}

// validate rejects values that the identity file and the GAZOR_USER=/GAZOR_PASS=
// lines cannot hold: both are one value per line, trimmed when read back. A server
// that sends a newline could otherwise add settings of its own.
func (id Identity) validate() error {
	for _, v := range []string{id.User, id.Pass} {
		if v == "" {
			return errors.New("empty user or pass")
		}
		if strings.TrimSpace(v) != v || strings.ContainsFunc(v, unicode.IsControl) {
			return errors.New("user or pass has control characters or surrounding spaces")
		}
	}
	return nil
}

// ParseIdentityFile reads a Razor2 identity file (key=value lines, '#'
// comments, per Razor2::Client::Config::read_file) and returns the user/pass.
// It returns ok=false if both fields are not present.
func ParseIdentityFile(r io.Reader) (Identity, bool) {
	var id Identity
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch strings.TrimSpace(k) {
		case "user":
			id.User = strings.TrimSpace(v)
		case "pass":
			id.Pass = strings.TrimSpace(v)
		}
	}
	if id.User == "" || id.Pass == "" {
		return Identity{}, false
	}
	return id, true
}

// ResolveIdentity applies the standard fallback chain for report/revoke
// credentials and returns the identity to use, or nil for anonymous (check
// works without an identity):
//
//	GAZOR_USER + GAZOR_PASS env
//	→ RAZOR_USER + RAZOR_PASS env (razor-agent compatible)
//	→ <home>/identity file (key=value)
//	→ nil
//
// flagUser/flagPass (e.g. from CLI flags) take precedence when both are set.
func ResolveIdentity(flagUser, flagPass, home string) *Identity {
	if flagUser != "" && flagPass != "" {
		return &Identity{User: flagUser, Pass: flagPass}
	}
	if u, p := os.Getenv("GAZOR_USER"), os.Getenv("GAZOR_PASS"); u != "" && p != "" {
		return &Identity{User: u, Pass: p}
	}
	if u, p := os.Getenv("RAZOR_USER"), os.Getenv("RAZOR_PASS"); u != "" && p != "" {
		return &Identity{User: u, Pass: p}
	}
	f, err := os.Open(filepath.Join(home, "identity")) // #nosec G304 -- operator-provided razor home (flag/env/default), not attacker input
	if err != nil {
		return nil
	}
	defer f.Close()
	if id, ok := ParseIdentityFile(f); ok {
		return &id
	}
	return nil
}

// WriteIdentityFile persists id as a Razor2 "user=...\npass=..." file (0600) —
// the same key=value format ParseIdentityFile reads back — and returns the path
// written. The write is atomic (temp + rename) so an interrupted save never
// truncates an identity file.
//
// With an explicit out path it writes exactly there (overwriting). Otherwise it
// writes <home>/identity, but never clobbers an existing active identity: if
// <home>/identity already exists it writes <home>/identity-<user> instead (or
// identity-<user>-2 and so on) and returns that path, so a re-registration cannot
// destroy an earlier login.
func WriteIdentityFile(home, out string, id Identity) (string, error) {
	if err := id.validate(); err != nil {
		return "", fmt.Errorf("write identity: %w", err)
	}
	// home/out are operator-provided (--homedir/--out, GAZOR_HOMEDIR/RAZOR_HOME),
	// not attacker input — same trust model as the rest of this file.
	body := []byte(fmt.Sprintf("user=%s\npass=%s\n", id.User, id.Pass))
	if out != "" {
		if dir := filepath.Dir(out); dir != "" {
			if err := os.MkdirAll(dir, 0o700); err != nil { // #nosec G301 G703 -- operator path
				return "", err
			}
		}
		if err := writeFileAtomic(out, body, 0o600); err != nil { // #nosec G304 G703 -- operator path
			return "", err
		}
		return out, nil
	}
	if err := os.MkdirAll(home, 0o700); err != nil { // #nosec G301 G703 -- operator home dir
		return "", err
	}
	return addIdentityFile(home, id.User, body)
}

// addIdentityFile saves body under the first free identity name and returns it.
// Linking a finished temporary file fails if the name is taken, so two
// registrations at the same time cannot overwrite each other and an interrupted
// save leaves no empty identity behind.
func addIdentityFile(home, user string, body []byte) (string, error) {
	tmp, err := writeTemp(home, body, 0o600)
	if err != nil {
		return "", err
	}
	defer func() { _ = os.Remove(tmp) }()
	base := filepath.Join(home, "identity")
	target := base
	for n := 1; ; n++ {
		err := os.Link(tmp, target)
		if err == nil {
			return target, nil
		}
		if !errors.Is(err, os.ErrExist) || n > 100 {
			return "", err
		}
		target = base + "-" + sanitizeUser(user)
		if n > 1 {
			target += "-" + strconv.Itoa(n)
		}
	}
}

// sanitizeUser keeps a registered username safe as a filename suffix.
func sanitizeUser(u string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9',
			r == '.', r == '-', r == '_', r == '@':
			return r
		default:
			return '_'
		}
	}, u)
}

// writeFileAtomic writes data to a temp file in the same directory then renames
// it over path, so a reader never observes a half-written credential file.
func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	tmp, err := writeTemp(filepath.Dir(path), data, perm)
	if err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// writeTemp writes data to a new, synced temporary file in dir and returns its name.
func writeTemp(dir string, data []byte, perm os.FileMode) (name string, err error) {
	tmp, err := os.CreateTemp(dir, ".identity-*")
	if err != nil {
		return "", err
	}
	defer func() {
		if cerr := tmp.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			_ = os.Remove(tmp.Name())
		}
	}()
	if err := tmp.Chmod(perm); err != nil {
		return "", err
	}
	if _, err := tmp.Write(data); err != nil {
		return "", err
	}
	// Without the sync a crash after the rename can leave an empty file.
	if err := tmp.Sync(); err != nil {
		return "", err
	}
	return tmp.Name(), nil
}
