package dcc

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

// DefaultServer is one host of the public anonymous DCC server pool. The bare
// "dcc.dcc-servers.net" no longer resolves; the pool is dcc1..dccN. DefaultServers
// lists a few for redundancy.
const DefaultServer = "dcc1.dcc-servers.net"

// DefaultServers is the fallback server list when Client.Servers is empty.
var DefaultServers = []Server{
	{Host: "dcc1.dcc-servers.net"},
	{Host: "dcc2.dcc-servers.net"},
	{Host: "dcc3.dcc-servers.net"},
	{Host: "dcc4.dcc-servers.net"},
}

const (
	maxXmits       = 4 // DCC_MAX_XMITS
	defaultTimeout = 5 * time.Second
)

// Server is a DCC server endpoint. Port 0 means the default 6277.
type Server struct {
	Host string
	Port int
}

func (s Server) port() int {
	if s.Port == 0 {
		return dccSrvrPort
	}
	return s.Port
}

// Client talks to DCC servers. The zero value is usable: it queries the public
// anonymous pool. Mirror of the gazor/gyzor Client shape.
type Client struct {
	Servers  []Server      // default: DefaultServers
	ClientID uint32        // 1 = anonymous (default)
	Password string        // for authenticated client-ids; empty = anonymous
	Timeout  time.Duration // total budget of one operation, DNS included; default 5s
	Verbose  bool          // log debug lines via Log
	Log      func(string)  // log sink; nil → stderr. Errors always logged.

	once sync.Once // guards hid/pid init (Client may be shared across goroutines)
	hid  uint32    // op_nums.h, randomised once
	pid  uint32    // op_nums.p
	rid  uint32    // op_nums.r, atomic

	addrMu    sync.Mutex           // guards addrCache
	addrCache map[Server]addrEntry // resolved UDP addr cache (short TTL)
}

// addrTTL bounds how long a resolved UDP address is reused before re-resolving,
// so the default-pool's four hostnames are not re-resolved on every message
// while still picking up DNS changes / failovers within a short window.
const addrTTL = 30 * time.Second

type addrEntry struct {
	addr *net.UDPAddr
	exp  time.Time
}

// resolve returns a (cached) UDP address for srv. A cached entry is reused until
// addrTTL elapses; resolution failures are not cached. The cache is safe for the
// shared Client used in gozer serve mode.
func (c *Client) resolve(ctx context.Context, srv Server) (*net.UDPAddr, error) {
	now := time.Now()
	c.addrMu.Lock()
	e, ok := c.addrCache[srv]
	c.addrMu.Unlock()
	if ok && now.Before(e.exp) {
		return e.addr, nil
	}
	if srv.port() < 1 || srv.port() > 65535 {
		return nil, fmt.Errorf("invalid port %d", srv.port())
	}
	var ips []netip.Addr
	if ip, err := netip.ParseAddr(srv.Host); err == nil {
		ips = []netip.Addr{ip} // the resolver would drop the zone of fe80::1%eth0
	} else if ips, err = lookupIP(ctx, "ip", srv.Host); err != nil {
		return nil, err
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("no address for %s", srv.Host)
	}
	// Prefer IPv4, as net.ResolveUDPAddr does.
	ip := ips[0].Unmap()
	for _, a := range ips {
		if a.Unmap().Is4() {
			ip = a.Unmap()
			break
		}
	}
	addr := net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip, uint16(srv.port()))) // #nosec G115 -- checked above
	c.addrMu.Lock()
	if c.addrCache == nil {
		c.addrCache = make(map[Server]addrEntry)
	}
	c.addrCache[srv] = addrEntry{addr: addr, exp: now.Add(addrTTL)}
	c.addrMu.Unlock()
	return addr, nil
}

// lookupIP is replaced in tests.
var lookupIP = net.DefaultResolver.LookupNetIP

// invalidateAddr drops a cached address after a connection/I/O failure so the
// next attempt re-resolves immediately instead of reusing a stale entry for the
// rest of its TTL (e.g. a server that changed IP or went away).
func (c *Client) invalidateAddr(srv Server) {
	c.addrMu.Lock()
	delete(c.addrCache, srv)
	c.addrMu.Unlock()
}

func (c *Client) logf(format string, args ...interface{}) {
	line := fmt.Sprintf(format, args...)
	if c.Log != nil {
		c.Log(line)
	} else {
		fmt.Fprintln(os.Stderr, "dcc: "+line)
	}
}

func (c *Client) vlogf(format string, args ...interface{}) {
	if c.Verbose {
		c.logf(format, args...)
	}
}

func (c *Client) servers() []Server {
	if len(c.Servers) == 0 {
		return DefaultServers
	}
	return c.Servers
}

// sender returns the client-id and signing password. An id other than anon
// with an empty password falls back to anonymous, as the C client does.
func (c *Client) sender() (uint32, []byte) {
	id := c.ClientID
	if id == 0 {
		id = dccIDAnon
	}
	if id == dccIDAnon || c.Password == "" {
		return dccIDAnon, nil
	}
	return id, signingKey(c.Password)
}

func (c *Client) timeout() time.Duration {
	if c.Timeout <= 0 {
		return defaultTimeout
	}
	return c.Timeout
}

// ensureIDs lazily fills the per-client transaction identifiers exactly once,
// safely even when the Client is shared across goroutines (e.g. serve mode).
func (c *Client) ensureIDs() {
	c.once.Do(func() {
		var b [8]byte
		_, _ = rand.Read(b[:])
		h := binary.LittleEndian.Uint32(b[0:4])
		if h == 0 {
			h = 1
		}
		c.hid = h
		p := binary.LittleEndian.Uint32(b[4:8])
		if p == 0 {
			p = uint32(os.Getpid()) // #nosec G115 -- pid fits the opaque 32-bit op_nums field
		}
		c.pid = p
	})
}

// Check queries the DCC servers for the message's checksums and returns the
// per-checksum counts. It does not increment any counts.
func (c *Client) Check(msg []byte) (Result, error) {
	return c.CheckContext(context.Background(), msg)
}

// CheckContext is Check bounded by ctx: a cancelled/expired ctx stops the DNS,
// retransmit and UDP-wait work promptly instead of running to the full Timeout.
func (c *Client) CheckContext(ctx context.Context, msg []byte) (Result, error) {
	cks := Checksums(msg)
	return c.send(ctx, opQuery, 0, cks)
}

// Many is the count of a message that is certainly bulk ("many" in DCC headers).
const Many = dccTgtsTooMany

// Report submits the message's checksums to the DCC servers, incrementing the
// counts by recipients (default 1). Use ReportN for a specific recipient count.
func (c *Client) Report(msg []byte) error {
	return c.ReportN(msg, 1)
}

// ReportContext is Report bounded by ctx.
func (c *Client) ReportContext(ctx context.Context, msg []byte) error {
	return c.ReportNContext(ctx, msg, 1)
}

// ReportN reports the message as received by n recipients: at most 2000, or Many
// for a message known to be bulk.
func (c *Client) ReportN(msg []byte, n uint32) error {
	return c.ReportNContext(context.Background(), msg, n)
}

// ReportNContext is ReportN bounded by ctx.
func (c *Client) ReportNContext(ctx context.Context, msg []byte, n uint32) error {
	if n == 0 {
		n = 1
	}
	// Servers do not answer a report with a higher count.
	switch {
	case n == Many:
		n = 1 | dccTgtsSpam // as dccproc -t many sends it
	case n > dccTgtsRptMax:
		return fmt.Errorf("dcc: cannot report %d recipients, the limit is %d", n, dccTgtsRptMax)
	}
	cks := Checksums(msg)
	_, err := c.send(ctx, opReport, n, cks)
	return err
}

// send builds the query/report, transmits it to each server in turn with
// retransmission, and decodes the first valid answer.
func (c *Client) send(ctx context.Context, op int, tgts uint32, cks []Checksum) (Result, error) {
	n := reportableCount(cks)
	if n == 0 {
		return Result{}, fmt.Errorf("dcc: no reportable checksums (body too short?)")
	}
	c.ensureIDs()
	sender, passwd := c.sender()
	nums := opNums{
		h: c.hid,
		p: c.pid,
		r: atomic.AddUint32(&c.rid, 1),
	}

	// One deadline for the whole operation: DNS, retransmissions and failover.
	ctx, cancel := context.WithTimeout(ctx, c.timeout())
	defer cancel()

	q := request{op: op, sender: sender, nums: nums, tgts: tgts, cks: cks, passwd: passwd, n: n}
	servers := c.servers()
	var counts []answerCount
	var err error
	if op == opReport && len(servers) > 1 {
		// A report must reach a single server: servers pass reports on to each
		// other, so every server that hears it counts it again. Silence does not
		// prove that a report was lost. A harmless query therefore finds the first
		// server that answers, and only that one gets the report.
		probe := q
		probe.op, probe.tgts = opQuery, 0
		probe.nums.r = atomic.AddUint32(&c.rid, 1)
		var srv Server
		if srv, _, err = c.race(ctx, servers, probe); err == nil {
			servers = []Server{srv}
		}
	}
	if err == nil {
		_, counts, err = c.race(ctx, servers, q)
	}
	if err != nil {
		c.logf("%s failed: %v", opName(op), err)
		return Result{}, err
	}
	return c.buildResult(cks, counts), nil
}

// request is one operation, the same for every server it is sent to.
type request struct {
	op     int
	sender uint32
	nums   opNums
	tgts   uint32
	cks    []Checksum
	passwd []byte
	n      uint32 // reportable checksums in cks
}

// race sends q to all servers at once and returns the first valid answer and who
// gave it. The other exchanges are stopped.
func (c *Client) race(ctx context.Context, servers []Server, q request) (Server, []answerCount, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	type res struct {
		srv    Server
		counts []answerCount
		err    error
	}
	out := make(chan res, len(servers))
	for _, srv := range servers {
		go func() {
			counts, err := c.exchange(ctx, srv, q)
			out <- res{srv, counts, err}
		}()
	}
	var lastErr error
	for range servers {
		r := <-out
		if r.err == nil {
			return r.srv, r.counts, nil
		}
		c.vlogf("server %s: %v", r.srv.Host, r.err)
		// What a server said tells more than another server's silence.
		if lastErr == nil || !errors.Is(r.err, errNoAnswer) {
			lastErr = r.err
		}
	}
	return Server{}, nil, lastErr
}

// errNoAnswer marks an exchange in which the server stayed silent.
var errNoAnswer = errors.New("no answer in time")

// exchange handles one server: resolve, send, retransmit with exponential
// backoff up to maxXmits, and wait for a matching answer until ctx ends.
func (c *Client) exchange(ctx context.Context, srv Server, q request) ([]answerCount, error) {
	raddr, err := c.resolve(ctx, srv)
	if err != nil {
		return nil, fmt.Errorf("resolve %s: %w", srv.Host, err)
	}
	conn, err := net.DialUDP("udp", nil, raddr)
	if err != nil {
		c.invalidateAddr(srv) // re-resolve next time instead of waiting out the TTL
		return nil, fmt.Errorf("dial %s: %w", srv.Host, err)
	}
	defer conn.Close()
	// Closing the socket ends a blocked read at once.
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()

	pkt := buildQuery(q.op, q.sender, q.nums, q.tgts, q.cks, q.passwd)
	backoff := c.timeout() / (1 << maxXmits)
	if backoff < 50*time.Millisecond {
		backoff = 50 * time.Millisecond
	}

	badSig := false
	for xmit := 0; xmit < maxXmits && ctx.Err() == nil; xmit++ {
		q.nums.t++
		binary.BigEndian.PutUint32(pkt[20:24], q.nums.t)
		signPacket(pkt, q.passwd)

		if _, err := conn.Write(pkt); err != nil {
			if ctx.Err() != nil {
				break
			}
			c.invalidateAddr(srv)
			return nil, fmt.Errorf("send to %s: %w", srv.Host, err)
		}
		c.vlogf("%s xmit %d to %s (%d checksums)", opName(q.op), xmit+1, srv.Host, q.n)

		counts, bad, err := readAnswer(conn, q, time.Now().Add(backoff))
		badSig = badSig || bad
		if err == nil {
			return counts, nil
		}
		if ctx.Err() != nil {
			break
		}
		if !errors.Is(err, errTimeout) {
			var opErr *net.OpError
			if errors.As(err, &opErr) {
				c.invalidateAddr(srv)
			}
			return nil, fmt.Errorf("%s: %w", srv.Host, err)
		}
		backoff *= 2
	}
	switch {
	case errors.Is(ctx.Err(), context.Canceled):
		return nil, ctx.Err()
	case badSig:
		return nil, fmt.Errorf("%s: %w; check the client-id and password", srv.Host, errBadSig)
	case len(q.passwd) != 0:
		// A real server says nothing to a client with a bad signature.
		return nil, fmt.Errorf("%s: %w; a wrong client-id or password has the same effect", srv.Host, errNoAnswer)
	}
	return nil, fmt.Errorf("%s: %w", srv.Host, errNoAnswer)
}

// readAnswer reads datagrams until a genuine answer arrives or the deadline
// passes. Anything else is skipped; badSig tells that an answer was skipped
// because it was not signed with our password.
func readAnswer(conn *net.UDPConn, q request, until time.Time) (counts []answerCount, badSig bool, err error) {
	bufp := answerBufPool.Get().(*[2048]byte)
	defer answerBufPool.Put(bufp)
	buf := bufp[:]
	_ = conn.SetReadDeadline(until)
	for {
		rn, err := conn.Read(buf)
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				return nil, badSig, errTimeout
			}
			return nil, badSig, fmt.Errorf("recv: %w", err)
		}
		counts, err := parseAnswer(buf[:rn], q.n, q.nums, q.passwd)
		switch {
		case errors.Is(err, errBadSig):
			badSig = true
		case !errors.Is(err, errMismatch):
			return counts, badSig, err
		}
	}
}

var answerBufPool = sync.Pool{
	New: func() any { return new([2048]byte) },
}

// buildResult pairs the answer counts with the reportable checksums, in order.
func (c *Client) buildResult(cks []Checksum, counts []answerCount) Result {
	var out []CkCount
	i := 0
	for _, ck := range cks {
		if !ck.Report || i >= len(counts) {
			continue
		}
		out = append(out, CkCount{
			Type:  ck.Type,
			Label: ck.Label,
			Cur:   counts[i].cur,
			Prev:  counts[i].prev,
		})
		i++
	}
	return Result{Counts: out}
}

var errTimeout = errors.New("dcc: timeout")

func opName(op int) string {
	switch op {
	case opQuery:
		return "query"
	case opReport:
		return "report"
	case opNop:
		return "nop"
	}
	return "op"
}
