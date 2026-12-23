package pyzor

// Accounts and signatures of the wire protocol, byte-compatible with the reference
// client (pyzor 1.1.2, account.py).

import (
	"crypto/rand"
	"crypto/sha1" // #nosec G505 -- pyzor wire protocol mandates SHA1; not a security primitive here
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

const (
	protoVersion  = "2.1"
	anonymousUser = "anonymous"
)

// Account is a client identity. The zero value / Anonymous is used when no
// accounts file matches the server.
type Account struct {
	Username string
	Salt     string
	Key      string
}

// Anonymous is the implicit account that always exists (username "anonymous",
// empty key).
var Anonymous = Account{Username: anonymousUser, Key: ""}

// hashKey mirrors account.hash_key:  lower(SHA1(user + ":" + lower(key))).
func hashKey(key, user string) string {
	sum := sha1.Sum([]byte(user + ":" + strings.ToLower(key))) // #nosec G401 -- pyzor protocol mandates SHA1
	return strings.ToLower(hex.EncodeToString(sum[:]))
}

// signMsg mirrors account.sign_msg:  lower(SHA1( SHA1(M).raw + ":T:K" ))
// where M is the signed message text, T the epoch timestamp and K the hashed key.
func signMsg(hashedKey string, timestamp int64, signedText string) string {
	inner := sha1.Sum([]byte(signedText)) // #nosec G401 -- pyzor protocol mandates SHA1
	outer := sha1.New()                   // #nosec G401 -- pyzor protocol mandates SHA1
	outer.Write(inner[:])
	outer.Write([]byte(fmt.Sprintf(":%d:%s", timestamp, hashedKey)))
	return strings.ToLower(hex.EncodeToString(outer.Sum(nil)))
}

// keyFromHexStr splits a "salt,key" accounts-file field, mirroring
// account.key_from_hexstr.
func keyFromHexStr(s string) (salt, key string, err error) {
	parts := strings.SplitN(s, ",", 2)
	if len(parts) != 2 {
		return "", "", errors.New("the key needs the form salt,key") // s can be the key
	}
	return parts[0], parts[1], nil
}

// GenKey produces a fresh pyzor "salt,key" pair (both lower-hex SHA1 strings)
// in the format the accounts file and the server expect. It mirrors the
// reference `pyzor genkey`:
//
//   - salt = SHA1(random)            — a per-key random value; only the salt is
//     persisted locally, never sent, so it merely makes the key
//     non-reversible. (The reference seeds it from math/random; we use
//     crypto/rand, which is strictly stronger and indistinguishable on the
//     wire since the raw salt is never recovered.)
//   - key  = random bytes            — when passphrase is empty (recommended).
//     When a passphrase is given, key =
//     SHA1(salt_digest + passphrase), byte-identical to the reference's
//     password-derived key so the resulting pair authenticates against pyzord.
//
// Only the key (with the username) is handed to the pyzord administrator; the
// salt stays client-side.
func GenKey(passphrase string) (salt, key string, err error) {
	rawSalt := make([]byte, sha1.Size)
	if _, err = rand.Read(rawSalt); err != nil {
		return "", "", fmt.Errorf("genkey: read random salt: %w", err)
	}
	var rawKey []byte
	if passphrase == "" {
		rawKey = make([]byte, sha1.Size)
		if _, err = rand.Read(rawKey); err != nil {
			return "", "", fmt.Errorf("genkey: read random key: %w", err)
		}
	}
	salt, key = deriveKey(rawSalt, rawKey, passphrase)
	return salt, key, nil
}

// deriveKey is the pure (deterministic, allocation-free of randomness) core of
// GenKey, split out so the salt/key derivation can be unit-tested against a
// fixed input vector. rawKey is consulted only when passphrase is empty.
func deriveKey(rawSalt, rawKey []byte, passphrase string) (salt, key string) {
	saltDigest := sha1.Sum(rawSalt) // #nosec G401 -- pyzor protocol mandates SHA1
	salt = strings.ToLower(hex.EncodeToString(saltDigest[:]))
	if passphrase == "" {
		return salt, strings.ToLower(hex.EncodeToString(rawKey))
	}
	h := sha1.New() // #nosec G401 -- pyzor protocol mandates SHA1
	h.Write(saltDigest[:])
	h.Write([]byte(passphrase))
	return salt, strings.ToLower(hex.EncodeToString(h.Sum(nil)))
}

// accountLine formats one accounts-file entry for a server, matching the
// "host : port : username : salt,key" form the reference pyzor writes and
// LoadAccounts parses.
func accountLine(s Server, acc Account) string {
	return fmt.Sprintf("%s : %d : %s : %s,%s", s.Host, s.Port, acc.Username, acc.Salt, acc.Key)
}

// parseAccountLine is the reverse of accountLine. The server is also returned when
// only the key is unusable.
func parseAccountLine(line string) (Server, Account, error) {
	parts := strings.Split(line, ":")
	if len(parts) != 4 {
		return Server{}, Account{}, fmt.Errorf("%d fields instead of host : port : username : salt,key", len(parts))
	}
	for i := range parts {
		parts[i] = strings.TrimSpace(parts[i])
	}
	port, err := strconv.Atoi(parts[1])
	if err != nil {
		return Server{}, Account{}, errors.New("the port is not a number")
	}
	server := Server{Host: parts[0], Port: port}
	salt, key, err := keyFromHexStr(parts[3])
	if err != nil {
		return server, Account{}, err
	}
	if salt == "" && key == "" {
		return server, Account{}, errors.New("the salt and the key are empty")
	}
	return server, Account{Username: parts[2], Salt: salt, Key: key}, nil
}

// validate refuses an identity that would change the meaning of a request, which has
// one header per line. The reference encodes a name outside ASCII, and no server
// knows the encoded name.
func (a Account) validate() error {
	if strings.ContainsFunc(a.Username, func(r rune) bool { return r < ' ' || r >= 0x7f }) {
		return errors.New("the username has to be printable ASCII")
	}
	return nil
}

// SaveAccount persists acc for every server into homedir/accounts (creating
// homedir 0700 and the file 0600). Any pre-existing entry for the same
// host:port is replaced (pyzor keys accounts by server, one per address), so
// re-registering is idempotent. The write is atomic (temp file + rename) so an
// interrupted save never truncates a working accounts file. An account that the
// file format cannot hold is an error: fields are separated by ":", so an IPv6
// server has to be registered under a host name.
func SaveAccount(homedir string, servers []Server, acc Account) (string, error) {
	if homedir == "" {
		return "", fmt.Errorf("save account: empty homedir")
	}
	if len(servers) == 0 {
		return "", fmt.Errorf("save account: no servers to register for")
	}
	if acc.Username == "" {
		return "", fmt.Errorf("save account: empty username")
	}
	for _, s := range servers {
		line := accountLine(s, acc)
		gotServer, gotAcc, err := parseAccountLine(line)
		if err != nil || gotServer != s || gotAcc != acc || strings.HasPrefix(line, "#") ||
			strings.ContainsFunc(line, func(r rune) bool { return r < ' ' || r >= 0x7f }) {
			return "", fmt.Errorf("save account: the accounts file cannot hold user %q for server %s: only printable ASCII, no \":\" in a name or address, no spaces around a name, no \",\" in the salt", acc.Username, s)
		}
	}
	if err := os.MkdirAll(homedir, 0o700); err != nil {
		return "", fmt.Errorf("save account: %w", err)
	}
	path := filepath.Join(homedir, "accounts")
	// Write to the file behind a symlink, not over the link.
	target := path
	if real, err := filepath.EvalSymlinks(path); err == nil {
		target = real
	} else if _, statErr := os.Lstat(path); statErr == nil {
		return "", fmt.Errorf("save account: %w", err)
	}

	// Servers whose existing lines we are about to replace.
	replace := make(map[string]bool, len(servers))
	for _, s := range servers {
		replace[s.addr()] = true
	}

	var kept []string
	if data, err := os.ReadFile(target); err == nil { // #nosec G304 -- operator-provided homedir (CLI flag/env), not attacker input
		for _, line := range strings.Split(string(data), "\n") {
			if a, ok := accountAddrOfLine(line); ok && replace[a] {
				continue // drop the stale entry; we re-add it below
			}
			if strings.TrimRight(line, "\r") != "" {
				kept = append(kept, strings.TrimRight(line, "\r"))
			}
		}
	} else if !os.IsNotExist(err) {
		return "", fmt.Errorf("save account: read %s: %w", path, err)
	}

	for _, s := range servers {
		kept = append(kept, accountLine(s, acc))
	}

	if err := writeFileAtomic(target, []byte(strings.Join(kept, "\n")+"\n"), 0o600); err != nil {
		return "", fmt.Errorf("save account: %w", err)
	}
	return path, nil
}

// accountAddrOfLine returns the "host:port" of an accounts-file line, or ok=false
// for blank/comment/malformed lines. Used to dedupe on re-register.
func accountAddrOfLine(line string) (addr string, ok bool) {
	line = strings.TrimSpace(strings.TrimRight(line, "\r"))
	if line == "" || strings.HasPrefix(line, "#") {
		return "", false
	}
	server, _, _ := parseAccountLine(line)
	return server.addr(), server != Server{}
}

// writeFileAtomic writes data to a temp file in the same directory then renames
// it over path, so a reader never observes a half-written accounts file.
func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".accounts-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }() // no-op once renamed
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil { // else a power cut can leave an empty file
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}
