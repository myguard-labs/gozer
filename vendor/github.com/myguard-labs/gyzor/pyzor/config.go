package pyzor

import (
	"bufio"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"strconv"
	"strings"
)

// The configuration files are those of the reference client in ~/.pyzor. An absent
// file is a normal situation. A file that exists but cannot be used is an error: the
// default would silently send digests to the public server, or without the account
// of the operator.

// ParseServer reads "host:port"; an IPv6 address needs brackets, as in
// "[2001:db8::1]:24441".
func ParseServer(s string) (Server, error) {
	host, p, err := net.SplitHostPort(s)
	if err != nil || host == "" || strings.ContainsFunc(host, isSpaceOrControl) {
		return Server{}, fmt.Errorf("invalid server %q: want host:port", s)
	}
	port, err := strconv.ParseUint(p, 10, 16)
	if err != nil || port == 0 {
		return Server{}, fmt.Errorf("invalid server %q: the port is a number from 1 to 65535", s)
	}
	return Server{Host: host, Port: int(port)}, nil
}

func isSpaceOrControl(r rune) bool { return r <= ' ' || r == 0x7f }

// configLines calls each for every line that is not empty and not a comment. An
// absent file has no lines.
func configLines(path string, each func(n int, line string) error) error {
	f, err := os.Open(path) // #nosec G304 -- operator-provided config path (CLI flag/env), not attacker input
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if err := each(n, line); err != nil {
			return fmt.Errorf("%s:%d: %w", path, n, err)
		}
	}
	if err := sc.Err(); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}

// ReadServers reads a pyzor "servers" file (one host:port per line). It returns
// nil when the file is absent or names no server. Unlike the reference it does not
// skip a line it cannot read.
func ReadServers(path string) ([]Server, error) {
	var servers []Server
	err := configLines(path, func(_ int, line string) error {
		s, err := ParseServer(line)
		if err != nil {
			return err
		}
		servers = append(servers, s)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return servers, nil
}

// ReadAccounts reads a pyzor "accounts" file ("host : port : username :
// salt,key"), keyed by host:port. Lines the reference client warns about and skips
// are returned as warnings; they never contain the key.
func ReadAccounts(path string) (accounts map[string]Account, warnings []string, err error) {
	accounts = map[string]Account{}
	err = configLines(path, func(n int, line string) error {
		s, acc, err := parseAccountLine(line)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("%s:%d: skipped: %v", path, n, err))
			return nil
		}
		accounts[s.addr()] = acc
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	return accounts, warnings, nil
}

// LoadServers is ReadServers with the public server for an empty list, also when
// the file cannot be used.
//
// Deprecated: use ReadServers, which reports the error.
func LoadServers(path string) []Server {
	if servers, err := ReadServers(path); err == nil && len(servers) > 0 {
		return servers
	}
	return []Server{DefaultServer}
}

// LoadAccounts is ReadAccounts without the warnings and the error.
//
// Deprecated: use ReadAccounts, which reports them.
func LoadAccounts(path string) map[string]Account {
	if accounts, _, err := ReadAccounts(path); err == nil {
		return accounts
	}
	return map[string]Account{}
}
