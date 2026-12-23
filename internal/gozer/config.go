// Package gozer is the in-process DCC/Razor/Pyzor backend for rspamd. It exposes
// one authenticated HTTP endpoint and answers /check, /report and /revoke by
// querying the three collaborative-filter networks. All three are spoken
// in-process by Go libraries: gazor (Razor), gyzor (Pyzor) and gdcc (DCC) — no
// subprocesses, no dccproc fork.
package gozer

import (
	"errors"
	"io/fs"
	"log"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/myguard-labs/gazor/razor"
)

// Config is gozer's runtime configuration, populated from the environment by
// LoadConfig. The field comments name the env var each value comes from.
type Config struct {
	Host           string        // GOZER_HOST              (default 0.0.0.0)
	Port           int           // GOZER_PORT              (default 8077)
	BackendTimeout time.Duration // GOZER_BACKEND_TIMEOUT   (default 6s)
	MaxConcurrent  int           // GOZER_MAX_CONCURRENT    (default = CPU count)
	MaxBody        int64         // fixed 8 MiB request-body cap
	Token          string        // GOZER_TOKEN[_FILE]      (required for POST)

	CacheTTL    time.Duration // GOZER_CACHE_TTL    (default 300s; 0 disables)
	CacheSize   int           // GOZER_CACHE_SIZE   (default 4096 in-memory entries)
	RedisURL    string        // GOZER_REDIS_URL    (empty -> in-process LRU only)
	RedisPrefix string        // GOZER_REDIS_PREFIX (default drp:check:)

	Verbose bool // GOZER_VERBOSE

	// LogStdout sends INFO/access logs to stdout instead of stderr
	// (GOZER_LOG_STDOUT). Errors and warnings always go to stderr regardless, so
	// a log shipper can separate the streams. Both are captured by Docker either
	// way; this is about routability/alerting.
	LogStdout bool // GOZER_LOG_STDOUT

	// Backend wiring.
	PyzorHome string // PYZOR_HOME (default /var/lib/pyzor)
	RazorHome string // RAZORHOME  (default /var/lib/razor)
	MinCf     string // RAZOR_MIN_CF (default "ac")

	// DNS-bypass pass-through: per-backend server/discovery overrides forwarded
	// to gyzor/gazor so the container can skip DNS entirely when it is flaky.
	PyzorServers   string // GYZOR_SERVERS   (comma host[:port]; empty => homedir/default)
	RazorDiscovery string // GAZOR_DISCOVERY (comma discovery host[:port]; empty => Razor2 default)

	// DCC (in-process via gdcc). Servers is a comma list of host[:port]; empty
	// uses the public anonymous pool. Identity falls back through DCC_IDS /
	// /var/dcc/ids to anonymous when id/pass are unset (gdcc.ResolveIdentity).
	DCCServers    string // DCC_SERVERS
	DCCClientID   uint32 // DCC_CLIENT_ID        (1 = anonymous)
	DCCClientPass string // DCC_CLIENT_PASSWD[_FILE]

	// Pyzor account for every server. Empty means the accounts file in PyzorHome,
	// else anonymous.
	PyzorUser string // GYZOR_USER
	PyzorKey  string // GYZOR_KEY[_FILE] (key, or "salt,key")
	PyzorSalt string // GYZOR_SALT       (cosmetic, not used to sign)

	// Razor identity for /report and /revoke, filled in by LoadRazorIdentity. Precedence: RAZOR_USER/RAZOR_PASS
	// env (or _FILE) > the gazor-identity file persisted in RazorHome by
	// `gozer razor-register`. Empty means report/revoke are unavailable
	// (anonymous /check still works).
	RazorUser string
	RazorPass string
}

// LoadConfig reads the environment into a Config, applying the documented
// defaults. The razor identity is not part of it: that depends on RazorHome, which a
// flag can still change.
func LoadConfig() *Config {
	c := &Config{
		Host:           envStr("GOZER_HOST", "0.0.0.0"),
		Port:           envInt("GOZER_PORT", 8077),
		BackendTimeout: envDur("GOZER_BACKEND_TIMEOUT", 6),
		MaxConcurrent:  envInt("GOZER_MAX_CONCURRENT", runtime.NumCPU()),
		MaxBody:        8 * 1024 * 1024,
		Token:          envOrFile("GOZER_TOKEN"),
		CacheTTL:       envDur("GOZER_CACHE_TTL", 300),
		CacheSize:      envInt("GOZER_CACHE_SIZE", 4096),
		RedisURL:       strings.TrimSpace(os.Getenv("GOZER_REDIS_URL")),
		RedisPrefix:    envStr("GOZER_REDIS_PREFIX", "drp:check:"),
		Verbose:        envBool("GOZER_VERBOSE"),
		LogStdout:      envBool("GOZER_LOG_STDOUT"),
		PyzorHome:      envStr("PYZOR_HOME", "/var/lib/pyzor"),
		RazorHome:      envStr("RAZORHOME", "/var/lib/razor"),
		MinCf:          envStr("RAZOR_MIN_CF", "ac"),
		PyzorUser:      strings.TrimSpace(os.Getenv("GYZOR_USER")),
		PyzorKey:       envOrFile("GYZOR_KEY"),
		PyzorSalt:      strings.TrimSpace(os.Getenv("GYZOR_SALT")),
		PyzorServers:   strings.TrimSpace(os.Getenv("GYZOR_SERVERS")),
		RazorDiscovery: strings.TrimSpace(os.Getenv("GAZOR_DISCOVERY")),
		DCCServers:     strings.TrimSpace(os.Getenv("DCC_SERVERS")),
		DCCClientID:    envUint32("DCC_CLIENT_ID", 0), // parsed directly as uint32, no truncation
		DCCClientPass:  envOrFile("DCC_CLIENT_PASSWD"),
	}
	c.sanitize()
	return c
}

const maxBackendTimeout = 10 * time.Minute

// sanitize clamps invalid numeric configuration to safe defaults so a bad env
// value cannot disable the service (GOZER_MAX_CONCURRENT=0 → every request 503)
// or crash it (a negative concurrency panics make(chan), an out-of-range port
// fails to bind). Each clamp is logged so the operator sees the override.
func (c *Config) sanitize() {
	clamp := func(name string, got, def int) int {
		log.Printf("[gozer] WARNING: invalid %s=%d; using %d", name, got, def)
		return def
	}
	if c.MaxConcurrent < 1 {
		c.MaxConcurrent = clamp("GOZER_MAX_CONCURRENT", c.MaxConcurrent, runtime.NumCPU())
	}
	if c.Port < 1 || c.Port > 65535 {
		c.Port = clamp("GOZER_PORT", c.Port, 8077)
	}
	if c.BackendTimeout <= 0 {
		log.Printf("[gozer] WARNING: invalid GOZER_BACKEND_TIMEOUT=%s; using 6s", c.BackendTimeout)
		c.BackendTimeout = 6 * time.Second
	}
	if c.BackendTimeout > maxBackendTimeout {
		log.Printf("[gozer] WARNING: GOZER_BACKEND_TIMEOUT=%s is too long; using %s", c.BackendTimeout, maxBackendTimeout)
		c.BackendTimeout = maxBackendTimeout
	}
	if c.MaxBody <= 0 {
		c.MaxBody = 8 * 1024 * 1024
	}
	if c.CacheSize < 1 {
		c.CacheSize = 4096
	}
	if c.CacheTTL < 0 {
		c.CacheTTL = 0 // negative is nonsensical; 0 disables the cache
	}
}

// IdentityFile is the path of the persisted razor credential inside RazorHome.
// Its format is two lines, "user=<u>" and "pass=<p>"; it is written by
// `gozer razor-register` and read back here. The name is distinct from the
// legacy perl razor-agents "identity" file so a recycled volume never confuses
// the two formats.
const IdentityFile = "gazor-identity"

// LoadRazorIdentity resolves the razor user/pass: env (RAZOR_USER/RAZOR_PASS, each
// honouring a _FILE form) wins; otherwise the gazor-identity file in RazorHome.
// Without either, report/revoke are unavailable for razor.
func (c *Config) LoadRazorIdentity() {
	user, pass := envOrFile("RAZOR_USER"), envOrFile("RAZOR_PASS")
	if user != "" && pass != "" {
		c.RazorUser, c.RazorPass = user, pass
		return
	}
	path := filepath.Join(c.RazorHome, IdentityFile)
	f, err := os.Open(path) // #nosec G304 G703 -- operator state dir (RazorHome), not attacker input
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			log.Printf("[gozer] WARNING: no razor identity: %v", err)
		}
		return
	}
	defer f.Close()
	id, ok := razor.ParseIdentityFile(f)
	if !ok {
		log.Printf("[gozer] WARNING: no razor identity: %s has no user and pass", path)
		return
	}
	c.RazorUser, c.RazorPass = id.User, id.Pass
}

// --- env helpers ---

// envOrFile returns the trimmed contents of $<name>_FILE if that file exists,
// else the trimmed value of $<name>. Mirrors the shell resolve() in
// init-bootstrap so secrets work the same way (Docker secrets via _FILE).
func envOrFile(name string) string {
	if f := os.Getenv(name + "_FILE"); f != "" {
		b, err := os.ReadFile(f) // #nosec G304 G703 -- operator-provided secret path (*_FILE env), not attacker input
		if err == nil {
			return strings.TrimSpace(string(b))
		}
		log.Printf("[gozer] WARNING: %s_FILE: %v; using %s", name, err, name)
	}
	return strings.TrimSpace(os.Getenv(name))
}

func envStr(name, def string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return def
}

// envParse returns the parsed value of an env var, or def when it is empty or, with
// a warning, when it cannot be parsed.
func envParse[T any](name string, def T, parse func(string) (T, error)) T {
	s := strings.TrimSpace(os.Getenv(name))
	if s == "" {
		return def
	}
	v, err := parse(s)
	if err != nil {
		log.Printf("[gozer] WARNING: invalid %s=%q; using %v", name, s, def) // #nosec G706 -- quoted
		return def
	}
	return v
}

func envInt(name string, def int) int { return envParse(name, def, strconv.Atoi) }

// envUint32 parses an env var directly as a 32-bit unsigned int (ParseUint with
// bitSize 32), so the result never truncates a wider value into uint32.
func envUint32(name string, def uint32) uint32 {
	return envParse(name, def, func(s string) (uint32, error) {
		n, err := strconv.ParseUint(s, 10, 32)
		return uint32(n), err
	})
}

// envDur reads a number of seconds (float, matching the original Python
// implementation) or a Go duration like "1m30s".
func envDur(name string, defSecs float64) time.Duration {
	def := time.Duration(defSecs * float64(time.Second))
	return envParse(name, def, func(s string) (time.Duration, error) {
		secs, err := strconv.ParseFloat(s, 64)
		if err != nil {
			return time.ParseDuration(s)
		}
		if !(math.Abs(secs) <= maxEnvSecs) { // NaN too
			return 0, strconv.ErrRange
		}
		return time.Duration(secs * float64(time.Second)), nil
	})
}

const maxEnvSecs = 1e9 // a time.Duration holds nine times that

func envBool(name string) bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(name))) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}
