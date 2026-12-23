package pyzor

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"
)

// DefaultServer is the public pyzor server used when no servers file is present.
var DefaultServer = Server{Host: "public.pyzor.org", Port: 24441}

const maxPacketSize = 8192

const defaultTimeout = 5 * time.Second

// maxFanout bounds the number of servers queried concurrently per operation, so
// a very large servers file cannot burst an unbounded number of goroutines/UDP
// sockets. Beyond this, queries run in bounded waves.
const maxFanout = 16

// addrTTL bounds reuse of a resolved UDP address before re-resolving.
const addrTTL = 30 * time.Second

// recvPool reuses the per-query 8 KiB receive buffer to cut allocation under
// high-volume use. parseResponse copies the fields it keeps, so the buffer is
// safe to return to the pool after a query.
var recvPool = sync.Pool{New: func() any { b := make([]byte, maxPacketSize); return &b }}

// Server is a pyzor server address.
type Server struct {
	Host string
	Port int
}

func (s Server) addr() string { return net.JoinHostPort(s.Host, strconv.Itoa(s.Port)) }

// String returns the address in the form ParseServer reads.
func (s Server) String() string { return s.addr() }

// EmptyDigest is the digest of a message without any usable text, such as one that
// holds only a picture. All those messages share it, so its counts say nothing
// about one of them: it is not checked, reported or whitelisted.
const EmptyDigest = "da39a3ee5e6b4b0d3255bfef95601890afd80709"

// ErrNoDigest is the error for reporting or whitelisting EmptyDigest.
var ErrNoDigest = errors.New("the message has no text to make a digest of")

// Client issues pyzor queries to one or more servers.
type Client struct {
	Servers  []Server
	Accounts map[string]Account // keyed by "host:port"

	// DefaultAccount, when its Username is non-empty, is used for EVERY server,
	// overriding the per-server Accounts map. It carries an identity supplied
	// explicitly on the CLI/env (--user/--key), which is meant to apply to
	// whatever server is contacted rather than be matched per address.
	DefaultAccount Account
	// Timeout bounds one whole operation: name lookup and all servers together.
	Timeout time.Duration

	// Verbose enables per-server debug logging. Server errors are logged
	// regardless of Verbose. Both go to Log (one preformatted line), or to
	// stderr when Log is nil — the shim points Log at its own logger.
	Verbose bool
	Log     func(string)

	// configErr makes every operation fail: with half a configuration a digest
	// could go to the wrong server or without the operator's account.
	configErr error

	addrMu    sync.Mutex           // guards addrCache
	addrCache map[string]addrEntry // resolved UDP addr cache (short TTL)
}

type addrEntry struct {
	addr *net.UDPAddr
	exp  time.Time
}

// lookupIP is replaced in tests.
var lookupIP = net.DefaultResolver.LookupNetIP

// resolve returns a (cached) UDP address for s, re-resolving after addrTTL.
// Resolution failures are not cached. Safe for the shared Client gozer reuses.
func (c *Client) resolve(ctx context.Context, s Server) (*net.UDPAddr, error) {
	key := s.addr()
	c.addrMu.Lock()
	e, ok := c.addrCache[key]
	c.addrMu.Unlock()
	if ok && time.Now().Before(e.exp) {
		return e.addr, nil
	}
	if s.Port < 1 || s.Port > 65535 {
		return nil, fmt.Errorf("invalid port %d", s.Port)
	}
	var ips []netip.Addr
	if ip, err := netip.ParseAddr(s.Host); err == nil {
		ips = []netip.Addr{ip} // the resolver would drop the zone of fe80::1%eth0
	} else if ips, err = lookupIP(ctx, "ip", s.Host); err != nil {
		return nil, err
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("no address for %s", s.Host)
	}
	// Prefer IPv4, as net.ResolveUDPAddr does.
	ip := ips[0].Unmap()
	for _, a := range ips {
		if a.Unmap().Is4() {
			ip = a.Unmap()
			break
		}
	}
	addr := net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip, uint16(s.Port))) // #nosec G115 -- checked above
	c.addrMu.Lock()
	if c.addrCache == nil {
		c.addrCache = make(map[string]addrEntry)
	}
	c.addrCache[key] = addrEntry{addr: addr, exp: time.Now().Add(addrTTL)}
	c.addrMu.Unlock()
	return addr, nil
}

// invalidateAddr drops a cached address after an I/O failure.
func (c *Client) invalidateAddr(s Server) {
	c.addrMu.Lock()
	delete(c.addrCache, s.addr())
	c.addrMu.Unlock()
}

// emit writes one preformatted log line to Log, or stderr if Log is nil.
func (c *Client) emit(s string) {
	if c.Log != nil {
		c.Log(s)
		return
	}
	fmt.Fprintln(os.Stderr, s)
}

// logErr always logs (errors); logDbg logs only when Verbose is set.
func (c *Client) logErr(format string, a ...any) { c.emit("pyzor: " + fmt.Sprintf(format, a...)) }
func (c *Client) logDbg(format string, a ...any) {
	if c.Verbose {
		c.emit("pyzor: " + fmt.Sprintf(format, a...))
	}
}

// ServerResult is the per-server outcome of a check.
type ServerResult struct {
	Server  Server
	Code    int
	Diag    string
	Count   int
	WLCount int
	Err     error
}

func (r ServerResult) ok() bool { return r.Err == nil && r.Code == okCode }

// failure is the reason this server did not accept the request, or nil.
func (r ServerResult) failure() error {
	switch {
	case r.Err != nil:
		return fmt.Errorf("%s: %w", r.Server, r.Err)
	case r.Code != okCode:
		return fmt.Errorf("%s: server answered %d %q", r.Server, r.Code, r.Diag)
	}
	return nil
}

// CheckResult aggregates a check across all servers.
type CheckResult struct {
	Count     int // highest report count of any server
	Whitelist int // highest whitelist count of any server
	Servers   []ServerResult
	// NoDigest is set when the message has no text to make a digest of. No server
	// was asked then, and the result is a complete "no hit".
	NoDigest bool
}

// Config configures a Client. If Servers is empty or Accounts is nil and Home is
// set, they are loaded from Home/servers and Home/accounts (drop-in with ~/.pyzor).
type Config struct {
	Home     string
	Servers  []Server
	Accounts map[string]Account
	// DefaultAccount overrides the per-server map for every server when set
	// (Username non-empty) — see Client.DefaultAccount.
	DefaultAccount Account
	Timeout        time.Duration
	Verbose        bool
	Log            func(string)
}

// New builds a Client from cfg, applying sane defaults (public.pyzor.org, 5s). A
// configuration file that exists but cannot be used makes every operation of the
// Client fail with that error; use Open to get it at once.
func New(cfg Config) *Client {
	c, err := Open(cfg)
	if err != nil {
		c = newClient(cfg, cfg.Servers, nil)
		c.configErr = err
	}
	return c
}

// Open is New for callers that want to know at once that the configuration files
// or the default account cannot be used.
func Open(cfg Config) (*Client, error) {
	servers, accounts := cfg.Servers, cfg.Accounts
	var warnings []string
	if len(servers) == 0 && cfg.Home != "" {
		var err error
		if servers, err = ReadServers(filepath.Join(cfg.Home, "servers")); err != nil {
			return nil, err
		}
	}
	if cfg.DefaultAccount.Username != "" {
		if err := cfg.DefaultAccount.validate(); err != nil {
			return nil, err
		}
	} else if accounts == nil && cfg.Home != "" {
		var err error
		if accounts, warnings, err = ReadAccounts(filepath.Join(cfg.Home, "accounts")); err != nil {
			return nil, err
		}
	}
	c := newClient(cfg, servers, accounts)
	for _, w := range warnings {
		c.logErr("%s", w)
	}
	return c, nil
}

func newClient(cfg Config, servers []Server, accounts map[string]Account) *Client {
	if len(servers) == 0 {
		servers = []Server{DefaultServer}
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	return &Client{
		Servers:        servers,
		Accounts:       accounts,
		DefaultAccount: cfg.DefaultAccount,
		Timeout:        timeout,
		Verbose:        cfg.Verbose,
		Log:            cfg.Log,
	}
}

func (c *Client) account(s Server) Account {
	// An explicit CLI/env identity applies to every server, overriding the file.
	if c.DefaultAccount.Username != "" {
		return c.DefaultAccount
	}
	if c.Accounts != nil {
		if a, ok := c.Accounts[s.addr()]; ok {
			return a
		}
	}
	return Anonymous
}

// Check computes the digest of the raw message and checks it (message-level API).
func (c *Client) Check(raw []byte) CheckResult {
	return c.CheckContext(context.Background(), raw)
}

// CheckContext is Check, ended early when ctx is done.
func (c *Client) CheckContext(ctx context.Context, raw []byte) CheckResult {
	return c.CheckDigestContext(ctx, Compute(raw))
}

// CheckDigest queries every server (concurrently) and aggregates. Count and
// Whitelist are the MAX across successful servers, not a sum: pyzor decides a hit
// per-server, and summing replicated/independent servers would inflate the count
// and create false hits. Use CheckResult.Hit for the pyzor-correct verdict.
func (c *Client) CheckDigest(dgst string) CheckResult {
	return c.CheckDigestContext(context.Background(), dgst)
}

// CheckDigestContext is CheckDigest, ended early when ctx is done.
func (c *Client) CheckDigestContext(ctx context.Context, dgst string) CheckResult {
	if dgst == EmptyDigest && c.configErr == nil {
		return CheckResult{NoDigest: true}
	}
	res := CheckResult{Servers: c.queryAll(ctx, opCheck, dgst)}
	for _, sr := range res.Servers {
		if !sr.ok() {
			continue
		}
		if sr.Count > res.Count {
			res.Count = sr.Count
		}
		if sr.WLCount > res.Whitelist {
			res.Whitelist = sr.WLCount
		}
	}
	return res
}

// Hit reports the reference-pyzor spam verdict for this check. It mirrors
// CheckClientRunner + scripts/pyzor exactly — spam iff:
//   - EVERY queried server replied OK (all_ok), AND
//   - at least one server's report count exceeds rCount (found_hit), AND
//   - NO server's whitelist count exceeds wlCount (a whitelist on ANY server
//     clears the hit; a whitelisted server is not itself counted as a hit).
//
// This is NOT a per-server "any hit" test: a server error, or a whitelist on a
// different server, makes the whole check a miss, exactly as pyzor decides it.
func (r CheckResult) Hit(rCount, wlCount int) bool {
	if len(r.Servers) == 0 {
		return false
	}
	foundHit := false
	for _, sr := range r.Servers {
		if !sr.ok() {
			return false // not all_ok -> never a hit
		}
		if sr.WLCount > wlCount {
			return false // whitelisted on any server clears the hit
		}
		if sr.Count > rCount {
			foundHit = true
		}
	}
	return foundHit
}

// AllOK reports whether the result is complete: every queried server returned a
// successful response, or there was nothing to ask.
func (r CheckResult) AllOK() bool {
	if len(r.Servers) == 0 {
		return r.NoDigest
	}
	for _, sr := range r.Servers {
		if !sr.ok() {
			return false
		}
	}
	return true
}

// Report computes the digest of the raw message and reports it as spam; true if
// every server accepted it.
func (c *Client) Report(raw []byte) bool { return c.ReportContext(context.Background(), raw) == nil }

// ReportContext is Report with the reason of a failure.
func (c *Client) ReportContext(ctx context.Context, raw []byte) error {
	return c.broadcast(ctx, opReport, Compute(raw))
}

// ReportDigest reports the digest as spam to every server; returns true if all OK.
func (c *Client) ReportDigest(dgst string) bool {
	return c.broadcast(context.Background(), opReport, dgst) == nil
}

// Whitelist computes the digest of the raw message and whitelists (revokes) it;
// true if every server accepted it.
func (c *Client) Whitelist(raw []byte) bool {
	return c.WhitelistContext(context.Background(), raw) == nil
}

// WhitelistContext is Whitelist with the reason of a failure.
func (c *Client) WhitelistContext(ctx context.Context, raw []byte) error {
	return c.broadcast(ctx, opWhitelist, Compute(raw))
}

// WhitelistDigest whitelists (revokes) the digest on every server; true if all OK.
func (c *Client) WhitelistDigest(dgst string) bool {
	return c.broadcast(context.Background(), opWhitelist, dgst) == nil
}

// Ping checks reachability of every server; true if all reply OK.
func (c *Client) Ping() bool { return c.PingContext(context.Background()) == nil }

// PingContext is Ping with the reason of a failure.
func (c *Client) PingContext(ctx context.Context) error { return c.broadcast(ctx, opPing, "") }

// broadcast sends one operation to all servers; the error joins what went wrong at
// each of them.
func (c *Client) broadcast(ctx context.Context, op, dgst string) error {
	if dgst == EmptyDigest {
		c.logErr("%s: %v", op, ErrNoDigest)
		return ErrNoDigest
	}
	results := c.queryAll(ctx, op, dgst)
	if len(results) == 0 {
		return errNoServers
	}
	var errs []error
	for _, sr := range results {
		if err := sr.failure(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

var errNoServers = errors.New("no pyzor servers configured")

// queryAll runs one query per server concurrently (a fresh request each, since
// every server gets its own Thread/Time/Sig) so total latency is bounded by the
// slowest server, not the sum — important with unreachable servers in a pipeline.
func (c *Client) queryAll(ctx context.Context, op, dgst string) []ServerResult {
	timeout := c.Timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	results := make([]ServerResult, len(c.Servers))
	var wg sync.WaitGroup
	// Bound concurrent goroutines/sockets so a huge servers list cannot burst
	// unbounded fan-out; beyond maxFanout, queries proceed in waves.
	sem := make(chan struct{}, maxFanout)
	for i, s := range c.Servers {
		wg.Add(1)
		sem <- struct{}{}
		go func(i int, s Server) {
			defer wg.Done()
			defer func() { <-sem }()
			sr := ServerResult{Server: s}
			resp, err := c.query(ctx, s, op, dgst)
			if err != nil {
				sr.Err = err
			} else {
				sr.Code, sr.Diag, sr.Count, sr.WLCount = resp.code, resp.diag, resp.count, resp.wlCount
			}
			results[i] = sr
		}(i, s)
	}
	wg.Wait()
	for _, sr := range results {
		if err := sr.failure(); err != nil {
			c.logErr("%s: %v", op, err)
		} else {
			c.logDbg("%s: %s: code=%d count=%d wl=%d", op, sr.Server, sr.Code, sr.Count, sr.WLCount)
		}
	}
	return results
}

// query signs and sends one request over UDP and waits for the answer to it.
func (c *Client) query(ctx context.Context, s Server, op, dgst string) (response, error) {
	if c.configErr != nil {
		return response{}, c.configErr
	}
	if ctx.Err() != nil {
		return response{}, timeoutError(ctx, nil)
	}
	raddr, err := c.resolve(ctx, s)
	if err != nil {
		return response{}, fmt.Errorf("resolve: %w", err)
	}
	conn, err := net.DialUDP("udp", nil, raddr)
	if err != nil {
		c.invalidateAddr(s) // re-resolve next time instead of waiting out the TTL
		return response{}, fmt.Errorf("dial: %w", err)
	}
	defer conn.Close()
	// Closing the socket ends a blocked read at once.
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()

	thread := generateThread()
	packet := newRequest(op, dgst).serialize(c.account(s), time.Now().Unix(), thread)
	if _, err := conn.Write(packet); err != nil {
		if ctx.Err() != nil {
			return response{}, timeoutError(ctx, nil)
		}
		c.invalidateAddr(s)
		return response{}, fmt.Errorf("send: %w", err)
	}
	bufp := recvPool.Get().(*[]byte)
	defer recvPool.Put(bufp)
	var skipped error
	for {
		n, err := conn.Read(*bufp)
		if err != nil {
			c.invalidateAddr(s)
			if ctx.Err() != nil {
				return response{}, timeoutError(ctx, skipped)
			}
			return response{}, fmt.Errorf("read: %w", err)
		}
		// Anyone can send a packet that looks as if it came from the server. One
		// that is not an answer to this request must not end the wait for it.
		resp, err := parseResponse((*bufp)[:n], thread, op)
		if errors.Is(err, errNotOurs) {
			skipped = err
			continue
		}
		return resp, err
	}
}

// timeoutError explains why the wait for an answer ended.
func timeoutError(ctx context.Context, skipped error) error {
	switch {
	case errors.Is(ctx.Err(), context.Canceled):
		return ctx.Err()
	case skipped != nil:
		return fmt.Errorf("no usable answer in time: %w (%w)", skipped, os.ErrDeadlineExceeded)
	}
	return fmt.Errorf("no answer in time: %w", os.ErrDeadlineExceeded)
}
