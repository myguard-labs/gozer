package dcc

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"unicode"
)

// Identity is a DCC client credential: a numeric client-id and its password.
// The anonymous identity is {ClientID: 1, Password: ""}.
type Identity struct {
	ClientID uint32
	Password string
}

// Anonymous reports whether this identity is the unauthenticated client.
func (id Identity) Anonymous() bool { return id.ClientID <= dccIDAnon || id.Password == "" }

// DefaultIDsPath is the conventional DCC identity file.
const DefaultIDsPath = "/var/dcc/ids"

// Client-ids run from 32768; 100 to 32767 are ids of servers (dcc_proto.h).
const (
	clientIDMin = 1 << 15
	clientIDMax = 1<<24 - 1
)

// validate reports why DCC cannot use id as a client credential, or why an ids
// file cannot hold it: the file is split on white space and '#' starts a comment.
func (id Identity) validate() error {
	if id.ClientID < clientIDMin || id.ClientID > clientIDMax {
		return fmt.Errorf("client-id must be between %d and %d (1 is the anonymous id, 100 to %d are server ids)",
			clientIDMin, clientIDMax, clientIDMin-1)
	}
	if id.Password == "" {
		return errors.New("empty password")
	}
	if len(id.Password) > passwdLen {
		return fmt.Errorf("password is longer than %d bytes", passwdLen)
	}
	for _, c := range id.Password {
		if unicode.IsSpace(c) || unicode.IsControl(c) || c == '#' {
			return errors.New("password must not contain white space, control characters or '#'")
		}
	}
	return nil
}

// ParseIdentityFile reads the first usable client identity from a DCC ids-format
// stream. Lines are "id[,options] passwd1 [passwd2]"; '#' starts a comment; blank
// lines and server ids are ignored. Only the current (first) password is used.
func ParseIdentityFile(r io.Reader) (Identity, bool) { return findIdentity(r, 0) }

// findIdentity is ParseIdentityFile for one client-id; 0 takes the first.
func findIdentity(r io.Reader, want uint32) (Identity, bool) {
	sc := bufio.NewScanner(r)
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		id, ok := parseIDLine(sc.Text())
		if ok && id.validate() == nil && (want == 0 || id.ClientID == want) {
			return id, true
		}
	}
	return Identity{}, false
}

// parseIDLine splits one ids-file line, without judging the values. ok is false
// for blank, comment and malformed lines.
func parseIDLine(line string) (id Identity, ok bool) {
	line, _, _ = strings.Cut(line, "#")
	fields := strings.Fields(line)
	if len(fields) < 2 {
		return Identity{}, false
	}
	num, _, _ := strings.Cut(fields[0], ",") // the id may carry ",option=..."
	n, err := strconv.ParseUint(num, 10, 32)
	if err != nil {
		return Identity{}, false
	}
	return Identity{ClientID: uint32(n), Password: fields[1]}, true
}

// ResolveIdentity applies the standard fallback chain and returns the client
// identity to use:
//
//	the given id and password (e.g. from CLI flags)
//	→ GDCC_CLIENT_ID + GDCC_CLIENT_PASSWD env
//	→ DCC_IDS env (path to an ids file)
//	→ /var/dcc/ids
//	→ anonymous (id 1)
//
// An id without a password selects that id in the ids files. Id 1 asks for the
// anonymous client and ends the chain.
func ResolveIdentity(flagID uint32, flagPasswd string) Identity {
	want, envID := flagID, envClientID()
	if want == 0 {
		want = envID
	}
	// The password in the environment goes with the id there, if there is one.
	if flagPasswd == "" && (envID == 0 || envID == want) {
		flagPasswd = os.Getenv("GDCC_CLIENT_PASSWD")
	}
	if want == dccIDAnon {
		return Identity{ClientID: dccIDAnon}
	}
	if want != 0 && flagPasswd != "" {
		return Identity{ClientID: want, Password: flagPasswd}
	}
	for _, p := range []string{os.Getenv("DCC_IDS"), DefaultIDsPath} {
		if p == "" {
			continue
		}
		f, err := os.Open(p) // #nosec G304 G703 -- operator-provided ids path (env/default), not attacker input
		if err != nil {
			continue
		}
		id, ok := findIdentity(f, want)
		_ = f.Close()
		if ok {
			return id
		}
	}
	return Identity{ClientID: dccIDAnon}
}

func envClientID() uint32 {
	if v := os.Getenv("GDCC_CLIENT_ID"); v != "" {
		if n, err := strconv.ParseUint(v, 10, 32); err == nil {
			return uint32(n)
		}
	}
	return 0
}

// WriteIdentityFile persists id to a DCC ids-format file ("id passwd" lines, the
// form ParseIdentityFile reads), creating the parent dir (0700) and the file
// (0600) if needed. An existing line for the same client-id is replaced where it
// stands; a new id goes before the others, because the first one is used. Comments
// and other ids are preserved, and so are the owner and mode of the file. The
// write is atomic (temp + rename) so an interrupted save never truncates a working
// ids file, but two writers at the same time can lose one of the changes.
//
// DCC has no client-side registration: the dccd operator issues the numeric
// client-id and password out of band. This only persists a credential you
// already have so later requests authenticate automatically — it does not
// obtain one. The anonymous id (1) needs no credential and is rejected here.
func WriteIdentityFile(path string, id Identity) error {
	if err := id.validate(); err != nil {
		return fmt.Errorf("write ids: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("write ids: %w", err)
	}
	// Write to the file behind a symlink, not over the link.
	if real, err := filepath.EvalSymlinks(path); err == nil {
		path = real
	} else if _, statErr := os.Lstat(path); statErr == nil {
		return fmt.Errorf("write ids: %w", err)
	}
	old, err := os.ReadFile(path) // #nosec G304 -- operator-provided ids path (flag/env/default), not attacker input
	if err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("write ids: %w", err)
	}
	if err := writeFileAtomic(path, updateIDs(string(old), id)); err != nil {
		return fmt.Errorf("write ids: %w", err)
	}
	return nil
}

// updateIDs returns the ids file text with id in it exactly once.
func updateIDs(old string, id Identity) []byte {
	entry := fmt.Sprintf("%d %s", id.ClientID, id.Password)
	var lines []string
	if old = strings.TrimRight(old, "\r\n"); old != "" {
		lines = strings.Split(old, "\n")
	}
	var kept []string
	first, placed := -1, false
	for _, line := range lines {
		have, ok := parseIDLine(line)
		if ok && have.ClientID == id.ClientID {
			if placed {
				continue
			}
			line, placed = entry, true
		} else if ok && first < 0 {
			first = len(kept)
		}
		kept = append(kept, line)
	}
	if !placed {
		if first < 0 {
			first = len(kept)
		}
		kept = slices.Insert(kept, first, entry)
	}
	return []byte(strings.Join(kept, "\n") + "\n")
}

// writeFileAtomic writes data to a temp file in the same directory then renames
// it over path, so a reader never observes a half-written ids file. A file that
// was there keeps its owner and mode, but others lose access; a new one gets 0600.
func writeFileAtomic(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".ids-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }() // no-op once renamed
	defer func() { _ = tmp.Close() }()
	if _, err := tmp.Write(data); err != nil {
		return err
	}
	if fi, err := os.Stat(path); err == nil {
		if err := keepOwner(tmp, fi); err != nil {
			return fmt.Errorf("keep the owner of %s: %w", path, err)
		}
		if err := tmp.Chmod(fi.Mode().Perm() &^ 0o007); err != nil {
			return err
		}
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
