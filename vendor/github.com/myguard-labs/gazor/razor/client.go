// Package razor is a from-scratch Go reimplementation of the Razor2 client
// (check / report / revoke), byte-compatible with the canonical razor-agents
// perl. The signature engines (Ephemeral/VR4, Whiplash/VR8), the preprocessing
// chain, the SIS/batched-query wire format and the discovery/greeting protocol
// are all ported from Razor2::* and verified against the perl source.
package razor

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// maxResponseBytes caps a single server response so a malicious or broken server
// cannot make the client buffer unbounded data.
const maxResponseBytes = 1 << 20 // 1 MiB

// maxQueries caps the signatures computed and queried for one message. Each URL
// host is a signature, a crafted message can name tens of thousands, and every
// batch of them costs a round trip out of the operation's time budget.
const maxQueries = 1024

// maxServers caps how many entries of a discovery reply are used.
const maxServers = 16

// ErrIncomplete is returned by the check functions when a message exceeds the
// MIME or signature limits and nothing that was examined is listed. The rest was
// never looked at, so the message must not be taken for "not spam". Revoke returns
// it when it has revoked only part of such a message.
var ErrIncomplete = errors.New("message exceeds the signature limits and was only partly handled")

// Defaults mirror Razor2::Client::Config.
const (
	DefaultDiscovery = "discovery.razor.cloudmark.com"
	DefaultPort      = 2703
	defaultBql       = 4
	defaultBqs       = 128
	agentName        = "gazor"
	razorVersion     = "2.85" // client/protocol version advertised to servers
)

// supportedEngines is razor's local set (Razor2::Client::Engine::supported_engines).
var supportedEngines = map[int]bool{4: true, 8: true}

// Identity is the registered nomination-server credential used for report/revoke.
type Identity struct {
	User string
	Pass string
}

// Client talks to razor servers. The zero value is usable after setting at
// least nothing — sensible defaults are filled in by Check/Report/Revoke.
type Client struct {
	Discovery   string   // discovery server (default DefaultDiscovery)
	Discoveries []string // optional discovery-server list; tried in order, first
	//             that returns servers wins. Bypasses Razor2 DNS-based
	//             discovery when set. Overrides Discovery when non-empty.
	Port       int           // server port (default DefaultPort)
	Server     string        // explicit catalogue/nomination server; skips discovery
	MinCf      string        // "ac", "ac+N", "ac-N", or a number; default "ac"
	UseEngines []int         // engines to use; default {4,8}
	Timeout    time.Duration // network timeout; default 15s
	Ident      *Identity     // credentials for report/revoke

	// Verbose enables per-operation debug logging. Errors are logged regardless
	// of Verbose. Both go to Log (a sink for one preformatted line), or to
	// stderr when Log is nil — the shim points Log at its own logger so library
	// diagnostics join the shim's output.
	Verbose bool
	Log     func(string)

	// mu serialises the public operations (Check/CheckSig/Report/Revoke/Register)
	// so a single Client shared across goroutines cannot interleave two protocol
	// sessions over the one connection/session state below.
	mu sync.Mutex

	conn     net.Conn
	br       *bufio.Reader
	srvConf  map[string]string
	greeting map[string]string
	engines  map[int]bool
	minCfVal int

	// opCtx/opDeadline bound ONE public operation (set under mu in the entry
	// points). opDeadline is the single total budget for the whole op —
	// discovery, failover, state negotiation, auth and every query batch share
	// it instead of each phase getting a fresh full Timeout.
	opCtx      context.Context
	opDeadline time.Time
}

// beginOp installs the per-operation context and total deadline. ctx==nil is
// treated as context.Background. Called under mu at the start of each public op.
func (c *Client) beginOp(ctx context.Context) {
	if ctx == nil {
		ctx = context.Background()
	}
	c.opCtx = ctx
	c.opDeadline = time.Now().Add(c.timeout())
	if d, ok := ctx.Deadline(); ok && d.Before(c.opDeadline) {
		c.opDeadline = d
	}
}

func (c *Client) endOp() {
	c.opCtx = nil
	c.opDeadline = time.Time{}
}

// withShare runs f with 1/n of the remaining time, so one server that does not
// answer cannot use up what the candidates after it need. It covers everything f
// does: name resolution, the connection, and every read and write.
func (c *Client) withShare(n int, f func() error) error {
	if whole := c.opDeadline; !whole.IsZero() {
		c.opDeadline = time.Now().Add(c.budget() / time.Duration(n))
		defer func() { c.opDeadline = whole }()
	}
	return f()
}

// budget is the remaining time for the current op, used for each network
// dial/read so the whole operation cannot exceed opDeadline. A floor keeps a
// final attempt from using a zero/negative deadline (which never times out).
func (c *Client) budget() time.Duration {
	if c.opDeadline.IsZero() {
		return c.timeout()
	}
	if rem := time.Until(c.opDeadline); rem > time.Millisecond {
		return rem
	}
	return time.Millisecond
}

// opErr reports why the current op must stop: its context is done, or its total
// deadline has passed. Otherwise nil.
func (c *Client) opErr() error {
	if c.opCtx != nil {
		if err := c.opCtx.Err(); err != nil {
			return err
		}
	}
	if !c.opDeadline.IsZero() && !time.Now().Before(c.opDeadline) {
		return context.DeadlineExceeded
	}
	return nil
}

func (c *Client) timeout() time.Duration {
	if c.Timeout > 0 {
		return c.Timeout
	}
	return 15 * time.Second
}

func (c *Client) useEngines() []int {
	if len(c.UseEngines) > 0 {
		return c.UseEngines
	}
	return []int{4, 8}
}

func (c *Client) port() int {
	if c.Port > 0 {
		return c.Port
	}
	return DefaultPort
}

func (c *Client) bql() int { return atoiDefault(c.srvConf["bql"], defaultBql) }
func (c *Client) bqs() int { return atoiDefault(c.srvConf["bqs"], defaultBqs) }

func (c *Client) ep4() string {
	if e := c.srvConf["ep4"]; e != "" {
		return e
	}
	return "7542-10"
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
func (c *Client) logErr(format string, a ...any) { c.emit("razor: " + fmt.Sprintf(format, a...)) }
func (c *Client) logDbg(format string, a ...any) {
	if c.Verbose {
		c.emit("razor: " + fmt.Sprintf(format, a...))
	}
}

// --- public API ---

// PartSig holds the offline-computed signatures for one body part.
type PartSig struct {
	Index int
	E4    string   // VR4 (Ephemeral) signature; empty if none
	E8    []string // VR8 (Whiplash) signatures
	Skip  bool     // part was skipped as empty
}

// Signatures computes the razor signatures for a raw message offline, using the
// default ep4 (7542-10) and engines {4,8} — no server contact. A message with
// more than 1,024 distinct signatures or parts is only partly covered. Useful for
// debugging and for callers that only need the digests.
func Signatures(mail []byte) []PartSig {
	c := &Client{engines: map[int]bool{4: true, 8: true}}
	msg := c.prepare(mail)
	_, _ = c.computeSigs(msg.parts, "7542-10") // no deadline is set, so no error
	out := make([]PartSig, 0, len(msg.parts))
	for i, p := range msg.parts {
		ps := PartSig{Index: i, Skip: p.skip, E8: p.sigs[8]}
		if s := p.sigs[4]; len(s) > 0 {
			ps.E4 = s[0]
		}
		out = append(out, ps)
	}
	return out
}

// Check returns whether mail (a raw RFC822 message) is known spam. A message too
// large to check completely returns ErrIncomplete unless a listed part was found.
func (c *Client) Check(mail []byte) (bool, error) {
	return c.CheckContext(context.Background(), mail)
}

// CheckContext is Check bounded by ctx: ctx's deadline (or Timeout) caps the
// whole operation, and a cancelled ctx aborts discovery/negotiation/queries.
func (c *Client) CheckContext(ctx context.Context, mail []byte) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.beginOp(ctx)
	defer c.endOp()
	spam, err := c.checkLocked(mail)
	if err != nil {
		c.logErr("check failed: %v", err)
	} else {
		c.logDbg("check: spam=%t (%d bytes)", spam, len(mail))
	}
	return spam, err
}

func (c *Client) checkLocked(mail []byte) (bool, error) {
	if err := c.checkMinCf(); err != nil {
		return false, err
	}
	if err := c.ensureCatalogue(); err != nil {
		return false, err
	}
	defer c.disconnect()

	// Distinguish a negotiation/config failure (no usable engines) from
	// legitimate ham: without engines we cannot make a verdict, so error rather
	// than silently returning "not spam".
	if len(c.engines) == 0 {
		return false, errNoEngines
	}

	msg := c.prepare(mail)
	cut, err := c.computeSigs(msg.parts, c.ep4())
	if err != nil {
		return false, err
	}

	// Stop at the first batch that settles the verdict.
	queries := c.buildCheckQueries(msg.parts)
	rows, err := c.ask(queries, func(rows []map[string]string) bool {
		return c.isListed(msg.parts, rows)
	})
	switch {
	case c.isListed(msg.parts, rows):
		return true, nil
	case err != nil:
		return false, err
	case cut || msg.truncated:
		return false, ErrIncomplete
	}
	// Perl logs an error answer and counts it as "not listed". The server did not
	// say that, so a caller must be able to tell the two apart.
	for _, r := range rows {
		if e, ok := r["err"]; ok {
			return false, fmt.Errorf("server returned err %q for a signature", e)
		}
	}
	return false, nil
}

var errNoEngines = errors.New("no usable engines negotiated with server")

// CheckSig checks a single precomputed signature (cmd-line style). ep4 is only
// needed for engine 4.
func (c *Client) CheckSig(engine int, sig, ep4 string) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.beginOp(context.Background())
	defer c.endOp()
	if err := c.checkMinCf(); err != nil {
		return false, err
	}
	if err := c.ensureCatalogue(); err != nil {
		return false, err
	}
	defer c.disconnect()
	if !c.engines[engine] {
		return false, fmt.Errorf("engine %d not supported by server", engine)
	}
	q := map[string]string{"a": "c", "e": strconv.Itoa(engine), "s": sig}
	if engine == 4 {
		if ep4 == "" {
			ep4 = c.ep4()
		}
		q["ep4"] = ep4
	}
	rows, err := c.ask([]map[string]string{q}, nil)
	if err != nil {
		return false, err
	}
	if e, ok := rows[0]["err"]; ok {
		return false, fmt.Errorf("server returned err %q", e)
	}
	return c.respIsSpam(rows[0]), nil
}

// Report submits mail as spam to a nomination server (requires Ident).
func (c *Client) Report(mail []byte) error { return c.ReportContext(context.Background(), mail) }

// ReportContext is Report bounded by ctx.
func (c *Client) ReportContext(ctx context.Context, mail []byte) error {
	err := c.reportOrRevoke(ctx, mail, false)
	if err != nil {
		c.logErr("report failed: %v", err)
	} else {
		c.logDbg("report: ok (%d bytes)", len(mail))
	}
	return err
}

// Revoke retracts a prior spam report for mail (requires Ident).
func (c *Client) Revoke(mail []byte) error { return c.RevokeContext(context.Background(), mail) }

// RevokeContext is Revoke bounded by ctx.
func (c *Client) RevokeContext(ctx context.Context, mail []byte) error {
	err := c.reportOrRevoke(ctx, mail, true)
	if err != nil {
		c.logErr("revoke failed: %v", err)
	} else {
		c.logDbg("revoke: ok (%d bytes)", len(mail))
	}
	return err
}

// --- signature computation ---

type part struct {
	body       []byte
	cleaned    []byte
	cleanedVR8 []byte
	skip       bool
	sigs       map[int][]string
	queries    []int // check: indexes into the deduplicated query list
}

// message is a mail split into its report headers and body parts.
type message struct {
	headers   []byte
	parts     []*part
	truncated bool // a MIME limit was hit: parts is not the whole message
}

func (c *Client) prepare(mail []byte) message {
	headers, bodyparts, truncated := prepMail(mail, true, agentName+" v"+razorVersion)
	msg := message{headers: headers, truncated: truncated, parts: make([]*part, 0, len(bodyparts))}
	for _, b := range bodyparts {
		msg.parts = append(msg.parts, &part{body: normalizeCRLF(b), sigs: map[int][]string{}})
	}
	return msg
}

// computeSigs ports Core.pm compute_sigs: preproc each part (VR8 then VR4),
// apply the empty-part skip rules, then compute the engine signatures. At most
// maxQueries distinct signatures are kept, plus one per engine for each part beyond that
// (a report needs one per part); cut says some were left out. The only error is
// the operation's deadline or cancellation.
func (c *Client) computeSigs(parts []*part, ep4 string) (cut bool, err error) {
	engines := c.sortedEngines()
	distinct := map[sigKey]bool{}
	for _, p := range parts {
		if err := c.opErr(); err != nil {
			return cut, err
		}
		p.cleanedVR8 = managerVR8.preproc(p.body)
		p.cleaned = managerVR4.preproc(p.body)
		clen := len(p.cleanedVR8)

		switch {
		case clen == 0:
			p.skip = true
		case clen < 128 && reContentOnly.Match(p.cleaned):
			p.skip = true
		case !reNonWS.Match(p.cleanedVR8):
			p.skip = true
		}
		if p.skip {
			continue
		}
		for _, e := range engines {
			switch e {
			case 4:
				if s := vr4Signature(p.cleaned, ep4); s != "" {
					p.sigs[4] = []string{s}
				}
			case 8:
				room := max(maxQueries-len(distinct), 1)
				all := vr8Signature(string(p.cleanedVR8), maxQueries+1) // one extra shows there were more
				cut = cut || len(all) > maxQueries
				var s []string
				for _, sig := range all { // one that an earlier part had as well takes no room
					if !distinct[sigKey{e, sig}] {
						if room == 0 {
							cut = true
							continue
						}
						room--
					}
					s = append(s, sig)
				}
				if len(s) > 0 {
					p.sigs[8] = s
				}
			}
			for _, s := range p.sigs[e] {
				distinct[sigKey{e, s}] = true
			}
		}
	}
	return cut || len(distinct) > maxQueries, nil
}

// sigKey identifies a signature; equal ones in different parts are asked once.
type sigKey struct {
	engine int
	sig    string
}

// reContentOnly matches the Core.pm "seems empty" rule: a body that is only
// Content-* header lines (no real content).
var reContentOnly = regexp.MustCompile(`(?s)^(Content\S*:[^\n]*\n\r?)+(Content\S*:[^\n]*)?\s*$`)

func (c *Client) sortedEngines() []int {
	var es []int
	for e := range c.engines {
		es = append(es, e)
	}
	sort.Ints(es)
	return es
}

// --- query building / response distribution ---

// buildCheckQueries returns one query per distinct signature, at most maxQueries,
// and records in each part which of them it depends on.
func (c *Client) buildCheckQueries(parts []*part) []map[string]string {
	var flat []map[string]string
	index := map[sigKey]int{}
	for _, p := range parts {
		p.queries = nil
		if p.skip {
			continue
		}
		for _, e := range c.sortedEngines() {
			for _, s := range p.sigs[e] {
				i, ok := index[sigKey{e, s}]
				if !ok {
					if len(flat) >= maxQueries {
						continue
					}
					i = len(flat)
					index[sigKey{e, s}] = i
					q := map[string]string{"a": "c", "e": strconv.Itoa(e), "s": s}
					if e == 4 {
						q["ep4"] = c.ep4()
					}
					flat = append(flat, q)
				}
				p.queries = append(p.queries, i)
			}
		}
	}
	return flat
}

// ask sends queries in batches and returns one reply row per query, in order. A
// missing or extra row would shift answers onto the wrong signature, so the count
// of every batch must match. If done is non-nil it is called after each
// batch and stops the exchange by returning true.
func (c *Client) ask(queries []map[string]string, done func([]map[string]string) bool) ([]map[string]string, error) {
	rows := make([]map[string]string, 0, len(queries))
	for _, batch := range toBatchedQuery(queries, c.bql(), c.bqs(), true) {
		want := batchRows(batch)
		resp, err := c.send(batch)
		if err != nil {
			return nil, err
		}
		got, err := fromBatchedQuery(resp, want)
		if err != nil {
			return nil, err
		}
		if len(got) != want {
			return nil, fmt.Errorf("response cardinality mismatch: got %d responses, want %d", len(got), want)
		}
		for _, r := range got {
			if !isAnswer(r) {
				return nil, errors.New("server reply holds neither a result nor an error")
			}
		}
		rows = append(rows, got...)
		if done != nil && done(rows) {
			break
		}
	}
	return rows, nil
}

// isAnswer reports whether a reply row answers a query: p for a check, res for a
// report or revoke, err for either. An empty row must not pass for "not listed".
func isAnswer(r map[string]string) bool {
	for _, k := range []string{"p", "res", "err"} {
		if _, ok := r[k]; ok {
			return true
		}
	}
	return false
}

// respIsSpam ports check_resp for logic_engines='any': sig present (p=1) and
// (no cf, or cf >= min_cf). err responses are never spam.
func (c *Client) respIsSpam(r map[string]string) bool {
	if _, ok := r["err"]; ok {
		return false
	}
	// Perl reads a missing p as "bad response, not spam"; only p=1 counts here too.
	if r["p"] == "1" {
		if cf, ok := r["cf"]; ok {
			return atoiDefault(cf, 0) >= c.minCfVal
		}
		return true
	}
	return false
}

// isListed ports check_logic with the defaults logic_engines='any',
// logic_method=4: any part with a spam answer and no contention makes the message
// spam. rows may still be growing: a part whose answers are not all in is not
// judged, because a later answer can report contention.
func (c *Client) isListed(parts []*part, rows []map[string]string) bool {
	for _, p := range parts {
		ct, hits, complete := 0, 0, true
		for _, i := range p.queries {
			if i >= len(rows) {
				complete = false
				break
			}
			if v, ok := rows[i]["ct"]; ok {
				ct = atoiDefault(v, 0)
			}
			if c.respIsSpam(rows[i]) {
				hits++
			}
		}
		if hits > 0 && ct == 0 && complete {
			return true
		}
	}
	return false
}

// --- report / revoke ---

func (c *Client) reportOrRevoke(ctx context.Context, mail []byte, revoke bool) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.beginOp(ctx)
	defer c.endOp()
	if c.Ident == nil || c.Ident.User == "" {
		return errors.New("report/revoke requires an Identity (register first)")
	}
	if err := c.ensureNomination(); err != nil {
		return err
	}
	defer c.disconnect()
	if err := c.authenticate(c.Ident); err != nil {
		return err
	}

	if len(c.engines) == 0 {
		return errNoEngines
	}

	msg := c.prepare(mail)
	cut, err := c.computeSigs(msg.parts, c.ep4())
	if err != nil {
		return err
	}
	if revoke {
		if err := c.sendRevoke(msg.parts); err != nil {
			return err
		}
		if cut || msg.truncated {
			return fmt.Errorf("the rest stays reported: %w", ErrIncomplete)
		}
		return nil
	}
	return c.sendReport(msg, atoiDefault(c.srvConf["dre"], 4))
}

// errNothingToSend is returned when a report or revoke has no signature to send:
// the message is empty, or it has no URL and the server only takes URL signatures.
var errNothingToSend = errors.New("message has no signature the server accepts; nothing was sent")

func (c *Client) sendReport(msg message, dre int) error {
	// rcheck round: ask whether the server already has each part's dre sig.
	var order []*part
	var queries []map[string]string
	for _, p := range msg.parts {
		if p.skip || len(p.sigs[dre]) == 0 {
			continue
		}
		q := map[string]string{"a": "r", "e": strconv.Itoa(dre), "s": p.sigs[dre][0]}
		if dre == 4 {
			q["ep4"] = c.ep4()
		}
		queries = append(queries, q)
		order = append(order, p)
	}
	if len(queries) == 0 {
		return errNothingToSend
	}
	rows, err := c.ask(queries, nil)
	if err != nil {
		return err
	}

	// Upload only the parts the server asked for (err=230), like Core.pm:
	// uploading the others would disclose text the server did not request.
	var wanted []*part
	accepted := 0
	var refused error
	for i, p := range order {
		switch err := checkAck(rows[i]); {
		case err != nil:
			refused = err
		case rows[i]["err"] == "230":
			wanted = append(wanted, p)
		default:
			accepted++
		}
	}
	if refused != nil {
		if len(wanted) == 0 && accepted == 0 {
			return refused
		}
		c.logErr("report: server refused part of the message: %v", refused)
	}
	if len(wanted) == 0 {
		return nil // server already has every part; nothing to upload
	}
	// Pack the report into one or more chunks (headers + as many part bodies as
	// fit under bqs), never truncating; submit each and validate the server's
	// acknowledgement so a rejected report is not reported as success.
	for _, chunk := range buildReportChunks(msg.headers, wanted, c.bqs()) {
		if strings.Contains(chunk, "\r\n.\r\n") {
			return errors.New("report contains the protocol's end marker; refusing to send it")
		}
		q := map[string]string{"a": "r", "message": chunk}
		resp, err := c.send(toBatchedQuery([]map[string]string{q}, c.bql(), c.bqs(), true)[0])
		if err != nil {
			return err
		}
		if err := checkUploadResp(resp); err != nil {
			return err
		}
	}
	return nil
}

// checkUploadResp validates the reply to an uploaded report chunk.
func checkUploadResp(resp string) error {
	rows, err := fromBatchedQuery(resp, 1)
	if err != nil {
		return err
	}
	if len(rows) != 1 {
		return fmt.Errorf("server sent %d acknowledgements for one upload", len(rows))
	}
	return checkAccepted(rows[0])
}

// checkAccepted validates a final acknowledgement. Unlike checkAck it refuses
// err=230: that asks for the mail, so nothing has been accepted yet.
func checkAccepted(h map[string]string) error {
	if h["err"] == "230" {
		return errors.New("server still asks for the message (err 230)")
	}
	return checkAck(h)
}

// checkAck validates one answer to the first report round (Core.pm rcheck_resp):
// res=1 ("accepted") and err=230 ("wants mail") are fine, anything else is not.
func checkAck(h map[string]string) error {
	if e, ok := h["err"]; ok && e != "230" {
		return fmt.Errorf("server returned err %q", e)
	}
	if h["res"] == "0" {
		return errors.New("server did not accept the report")
	}
	// An empty/field-less ack must not pass as success: require an explicit
	// recognized success marker (res=1, or err=230 "wants mail").
	if h["res"] != "1" && h["err"] != "230" {
		return errors.New("report response missing a success result (res=1 / err=230)")
	}
	return nil
}

func (c *Client) sendRevoke(parts []*part) error {
	var flat []map[string]string
	seen := map[sigKey]bool{}
	for _, p := range parts {
		if p.skip {
			continue
		}
		for _, e := range c.sortedEngines() {
			for _, s := range p.sigs[e] {
				if seen[sigKey{e, s}] {
					continue
				}
				seen[sigKey{e, s}] = true
				flat = append(flat, map[string]string{"a": "revoke", "e": strconv.Itoa(e), "s": s})
			}
		}
	}
	if len(flat) == 0 {
		return errNothingToSend
	}
	rows, err := c.ask(flat, nil)
	if err != nil {
		return err
	}
	for _, r := range rows {
		if err := checkAccepted(r); err != nil {
			return err
		}
	}
	return nil
}

// buildReportChunks ports make_query(report): pack the headers plus as many part
// bodies as fit under bqs*1024 into each chunk, emitting MULTIPLE chunks rather
// than truncating once the limit is hit (the perl @dudes loop). At least one
// body is always placed per chunk to guarantee forward progress (prep_part caps
// bodies, so a single body+headers stays under the limit in practice).
func buildReportChunks(headers []byte, parts []*part, bqs int) []string {
	limit := bqs * 1024
	var bodies [][]byte
	for _, p := range parts {
		if !p.skip {
			bodies = append(bodies, p.body)
		}
	}
	var chunks []string
	for n := 0; n < len(bodies); {
		var sb strings.Builder
		sb.Write(headers)
		for n < len(bodies) {
			// stop this chunk once another body would exceed the limit, but only
			// after at least one body has been added (forward progress).
			if sb.Len() > len(headers) && sb.Len()+len(bodies[n]) >= limit {
				break
			}
			sb.WriteString("\r\n")
			sb.Write(bodies[n])
			n++
		}
		chunks = append(chunks, sb.String())
	}
	return chunks
}

// --- registration / auth ---

// Register obtains a new nomination-server identity (a=reg).
func (c *Client) Register(user, pass string) (*Identity, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.beginOp(context.Background())
	defer c.endOp()
	if err := c.ensureNomination(); err != nil {
		return nil, err
	}
	defer c.disconnect()
	q := map[string]string{"a": "reg", "registrar": agentName}
	if user != "" {
		q["user"] = user
	}
	if pass != "" {
		q["pass"] = pass
	}
	resp, err := c.send(makesis(q))
	if err != nil {
		return nil, err
	}
	r := parsesis(resp)
	if e := r["err"]; e != "" {
		return nil, fmt.Errorf("register failed: err %q", e)
	}
	if r["res"] != "1" {
		return nil, fmt.Errorf("register failed: res %q", r["res"])
	}
	id := &Identity{User: r["user"], Pass: r["pass"]}
	if err := id.validate(); err != nil {
		return nil, fmt.Errorf("register failed: server sent an unusable identity: %w", err)
	}
	return id, nil
}

// authenticate ports Core.pm authenticate: a=ai -> achal -> HMAC(aresp) -> a=auth.
func (c *Client) authenticate(id *Identity) error {
	if id.User == "" || id.Pass == "" {
		return errors.New("authenticate: empty user/pass")
	}
	resp, err := c.send(makesis(map[string]string{
		"a": "ai", "user": id.User, "cn": "razor-agents", "cv": razorVersion,
	}))
	if err != nil {
		return err
	}
	r := parsesis(resp)
	if e := r["err"]; e != "" {
		return fmt.Errorf("authenticate (ai) failed: err %q", e)
	}
	if r["achal"] == "" {
		return errors.New("authenticate (ai) failed: server sent no challenge")
	}
	iv1, iv2 := xorKey(id.Pass)
	aresp := hmacSHA1(r["achal"], iv1, iv2)
	resp, err = c.send(makesis(map[string]string{"a": "auth", "aresp": aresp}))
	if err != nil {
		return err
	}
	r = parsesis(resp)
	if e := r["err"]; e != "" {
		return fmt.Errorf("authenticate (auth) failed: err %q", e)
	}
	if r["res"] != "1" {
		return fmt.Errorf("authentication failed for user %q", id.User)
	}
	return nil
}

// --- connection / discovery ---

func (c *Client) ensureCatalogue() error  { return c.ensureServer("catalogue") }
func (c *Client) ensureNomination() error { return c.ensureServer("nomination") }

func (c *Client) ensureServer(kind string) error {
	if c.Server != "" {
		return c.connectAndPrepare(c.Server)
	}
	// Reuse a recently discovered server list so fresh per-request clients
	// (gozer builds one per message) don't repeat the separate discovery TCP
	// handshake every time. The list is just hostnames; a short TTL picks up
	// Cloudmark changes, and an all-candidates-failed result re-discovers.
	addrs := make([]string, 0, len(c.discoveryList()))
	for _, d := range c.discoveryList() {
		addrs = append(addrs, c.serverAddr(d))
	}
	cacheKey := kind + "\x00" + strings.Join(addrs, ",")
	servers, cached := discCacheGet(cacheKey)
	if !cached {
		var err error
		servers, err = c.discover(kind)
		if err != nil {
			return err
		}
		discCachePut(cacheKey, servers)
	}
	var lastErr error
	for i, s := range servers {
		if err := c.opErr(); err != nil {
			return err // cancelled/expired — stop trying candidates
		}
		lastErr = c.withShare(len(servers)-i, func() error { return c.connectAndPrepare(s) })
		if lastErr == nil {
			return nil
		}
	}
	// every candidate failed — drop the cached list so the next op re-discovers
	discCacheDel(cacheKey)
	if lastErr == nil {
		lastErr = fmt.Errorf("no %s servers discovered", kind)
	}
	return lastErr
}

// discCache is a process-global, concurrency-safe short-TTL cache of discovered
// catalogue/nomination server lists, shared across the fresh Clients gozer
// builds per request so discovery is not repeated on every message.
var (
	discMu    sync.Mutex
	discCache = map[string]discEntry{}
)

type discEntry struct {
	servers []string
	exp     time.Time
}

const discCacheTTL = 5 * time.Minute

func discCacheGet(key string) ([]string, bool) {
	discMu.Lock()
	defer discMu.Unlock()
	if e, ok := discCache[key]; ok && time.Now().Before(e.exp) {
		return e.servers, true
	}
	return nil, false
}

func discCachePut(key string, servers []string) {
	now := time.Now()
	discMu.Lock()
	defer discMu.Unlock()
	for k, e := range discCache {
		if !now.Before(e.exp) {
			delete(discCache, k)
		}
	}
	discCache[key] = discEntry{servers: servers, exp: now.Add(discCacheTTL)}
}

func discCacheDel(key string) {
	discMu.Lock()
	delete(discCache, key)
	discMu.Unlock()
}

// discoveryList returns the discovery servers to try, in order: the explicit
// Discoveries list if set, else the single Discovery (or the built-in default).
func (c *Client) discoveryList() []string {
	if len(c.Discoveries) > 0 {
		return c.Discoveries
	}
	if c.Discovery != "" {
		return []string{c.Discovery}
	}
	return []string{DefaultDiscovery}
}

// discover queries the discovery server(s) for catalogue ("csl") / nomination
// ("nsl") server lists (Core.pm discover). Multiple discovery servers are tried
// in order; the first that returns a usable list wins (DNS-bypass failover).
func (c *Client) discover(kind string) ([]string, error) {
	want := map[string]string{"catalogue": "csl", "nomination": "nsl"}[kind]
	var lastErr error
	list := c.discoveryList()
	for i, disc := range list {
		if err := c.opErr(); err != nil {
			return nil, err
		}
		var servers []string
		err := c.withShare(len(list)-i, func() (err error) {
			servers, err = c.discoverFrom(disc, want)
			return err
		})
		if err != nil {
			lastErr = err
			c.logDbg("discovery %s failed: %v", disc, err)
			continue
		}
		return servers, nil
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no discovery servers configured")
	}
	return nil, lastErr
}

// discoverFrom queries a single discovery server for the wanted server list.
func (c *Client) discoverFrom(disc, want string) ([]string, error) {
	conn, br, err := c.dial(disc)
	if err != nil {
		return nil, fmt.Errorf("discovery dial %s: %w", disc, err)
	}
	defer conn.Close()
	if _, err := readGreeting(conn, br, c.budget()); err != nil {
		return nil, c.opCause(err)
	}
	c.conn, c.br = conn, br
	resp, err := c.send("a=g&pm=" + want + "\r\n")
	c.conn, c.br = nil, nil
	if err != nil {
		return nil, err
	}
	rows, err := fromBatchedQuery(resp, maxInfoRows)
	if err != nil {
		return nil, err
	}
	var servers []string
	seen := map[string]bool{}
	for _, h := range rows {
		if v := h[want]; v != "" && !seen[v] && len(servers) < maxServers {
			seen[v] = true
			servers = append(servers, v)
		}
	}
	if len(servers) == 0 {
		return nil, fmt.Errorf("discovery server %s returned no %s servers", disc, want)
	}
	return servers, nil
}

// connectAndPrepare dials a server, parses the greeting, fetches its state
// (a=g&pm=state), and computes the engine set + min_cf (compute_server_conf).
func (c *Client) connectAndPrepare(server string) error {
	if err := c.opErr(); err != nil {
		return err // cancelled/expired before dialing
	}
	conn, br, err := c.dial(server)
	if err != nil {
		return err
	}
	greeting, err := readGreeting(conn, br, c.budget())
	if err != nil {
		_ = conn.Close()
		return c.opCause(err)
	}
	if greeting["sn"] == "" {
		_ = conn.Close()
		return fmt.Errorf("server %s: unparsable greeting", server)
	}
	c.conn, c.br = conn, br
	c.greeting = greeting
	c.srvConf = map[string]string{}

	if greeting["a"] == "cg" {
		if err := c.writeMsg("cn=razor-agents&cv=" + razorVersion + "\r\n"); err != nil {
			c.disconnect()
			return err
		}
	}
	// We never cache srl, so always fetch state.
	resp, err := c.send("a=g&pm=state\r\n")
	if err != nil {
		c.disconnect()
		return err
	}
	rows, err := fromBatchedQuery(resp, maxInfoRows)
	if err != nil {
		c.disconnect()
		return err
	}
	for _, h := range rows {
		for k, v := range h {
			c.srvConf[k] = v
		}
	}
	c.computeServerConf()
	return nil
}

// reEp4 is the syntax of the ep4 parameter: a seed and the separator's bytes.
var reEp4 = regexp.MustCompile(`^[0-9]+(-[0-9]+)+$`)

// computeServerConf ports Core.pm compute_server_conf: min_cf from ac, ep4 from
// the greeting, engines from the server's se bitfield ∩ use_engines ∩ supported.
func (c *Client) computeServerConf() {
	c.minCfVal = c.computeMinCf()
	if e := c.greeting["ep4"]; e != "" {
		c.srvConf["ep4"] = e
	}
	serverEng := hexbits2hash(c.srvConf["se"])
	c.engines = map[int]bool{}
	for _, e := range c.useEngines() {
		if supportedEngines[e] && serverEng[e] {
			c.engines[e] = true
		}
	}
	// Without a usable ep4 engine 4 yields no signature at all, and a mail with
	// nothing to ask about reads as "not listed".
	if !reEp4.MatchString(c.ep4()) {
		delete(c.engines, 4)
	}
}

// reMinCf is the MinCf syntax: ac, ac+N, ac-N, or a number.
var reMinCf = regexp.MustCompile(`^(ac([+-][0-9]+)?|[0-9]+)?$`)

// checkMinCf rejects a MinCf that computeMinCf would silently replace.
func (c *Client) checkMinCf() error {
	if !reMinCf.MatchString(strings.ReplaceAll(c.MinCf, " ", "")) {
		return fmt.Errorf("invalid minimum confidence %q: want ac, ac+N, ac-N or a number", c.MinCf)
	}
	return nil
}

func (c *Client) computeMinCf() int {
	ac := atoiDefault(c.srvConf["ac"], 0)
	minCf := strings.ReplaceAll(c.MinCf, " ", "")
	if minCf == "" {
		minCf = "ac"
	}
	cf := ac
	switch {
	case strings.HasPrefix(minCf, "ac+"):
		cf = ac + atoiDefault(minCf[3:], 0)
	case strings.HasPrefix(minCf, "ac-"):
		cf = ac - atoiDefault(minCf[3:], 0)
	case minCf == "ac":
		cf = ac
	default:
		if n, err := strconv.Atoi(minCf); err == nil {
			cf = n
		}
	}
	if cf > 100 {
		cf = 100
	}
	if cf < 0 {
		cf = 0
	}
	return cf
}

// --- low-level network ---

func (c *Client) dial(server string) (net.Conn, *bufio.Reader, error) {
	ctx := c.opCtx
	if ctx == nil {
		ctx = context.Background()
	}
	// The dialer's timeout covers name resolution as well as the connection.
	conn, err := (&net.Dialer{Timeout: c.budget()}).DialContext(ctx, "tcp", c.serverAddr(server))
	if err != nil {
		return nil, nil, err
	}
	// Closing the connection is what makes a cancelled operation return at once
	// instead of waiting for the network deadline.
	oc := opConn{Conn: conn, stop: context.AfterFunc(ctx, func() { _ = conn.Close() })}
	return oc, bufio.NewReader(oc), nil
}

// opConn is a connection that is closed when the operation's context ends.
type opConn struct {
	net.Conn
	stop func() bool
}

func (c opConn) Close() error {
	c.stop()
	return c.Conn.Close()
}

// opCause replaces a network error by the reason the operation ended, if it did:
// a cancelled context shows up as "use of closed network connection".
func (c *Client) opCause(err error) error {
	if e := c.opErr(); e != nil {
		return e
	}
	return err
}

// serverAddr resolves a server entry to a dial address. An entry that already
// carries a port (host:port, [ipv6]:port) is used verbatim; otherwise the
// default port is applied. This lets --server / --discovery / Discoveries
// entries pin an explicit port (e.g. 127.0.0.1:2703 for a DNS-bypass) instead
// of always re-wrapping the global port — which produced the bogus host
// "127.0.0.1:2703" and broke the lookup.
func (c *Client) serverAddr(server string) string {
	if _, _, err := net.SplitHostPort(server); err == nil {
		return server // already host:port (or [ipv6]:port)
	}
	host := server
	if strings.HasPrefix(server, "[") && strings.HasSuffix(server, "]") {
		host = server[1 : len(server)-1] // bracketed IPv6 without a port
	}
	return net.JoinHostPort(host, strconv.Itoa(c.port()))
}

func (c *Client) disconnect() {
	if c.conn == nil {
		return
	}
	if c.opErr() == nil {
		_ = c.conn.SetWriteDeadline(time.Now().Add(min(c.budget(), 2*time.Second)))
		_, _ = c.conn.Write([]byte("a=q\r\n"))
	}
	_ = c.conn.Close()
	c.conn, c.br = nil, nil
}

// send writes one message and reads its reply (Core.pm _send).
func (c *Client) send(msg string) (string, error) {
	if c.conn == nil {
		return "", errors.New("not connected")
	}
	if err := c.opErr(); err != nil {
		return "", err // cancelled/expired between batches
	}
	if err := c.writeMsg(msg); err != nil {
		return "", err
	}
	resp, err := readResponse(c.conn, c.br, c.budget())
	if err != nil {
		return "", c.opCause(err)
	}
	return resp, nil
}

func (c *Client) writeMsg(m string) error {
	if err := c.conn.SetWriteDeadline(time.Now().Add(c.budget())); err != nil {
		return err
	}
	if _, err := c.conn.Write([]byte(m)); err != nil {
		return c.opCause(err)
	}
	return nil
}

// readLineLimited reads up to and including the next '\n', but bounds the line
// at max bytes so a malicious server cannot make ReadString allocate an
// unbounded line that has no newline (the size guards downstream only run AFTER
// ReadString returns). ReadByte is buffered, so this stays cheap.
func readLineLimited(br *bufio.Reader, max int) (string, error) {
	var sb strings.Builder
	for {
		// ReadSlice returns a buffer-sized fragment up to (and including) '\n';
		// ErrBufferFull means the line is longer than the bufio buffer, so keep
		// reading fragments. This is far cheaper than ReadByte per byte while
		// still bounding the line at max.
		frag, err := br.ReadSlice('\n')
		sb.Write(frag)
		if sb.Len() > max {
			return sb.String(), fmt.Errorf("line exceeded %d bytes", max)
		}
		if err == nil {
			return sb.String(), nil // delimiter found — one full line
		}
		if err == bufio.ErrBufferFull {
			continue // more of this line remains in the stream
		}
		return sb.String(), err // EOF / timeout / other
	}
}

// readGreeting reads the single-line server greeting and parses it.
func readGreeting(conn net.Conn, br *bufio.Reader, timeout time.Duration) (map[string]string, error) {
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	line, err := readLineLimited(br, maxResponseBytes)
	if err != nil {
		return nil, fmt.Errorf("incomplete server greeting: %w", err)
	}
	return parsesis(line), nil
}

// readResponse reads one complete reply within timeout. A reply whose first line
// starts with "-" is a batch and ends with a ".\r\n" line; any other reply is a
// single line. A reply that is cut short is an error: half a confidence value or a
// missing row must never pass for an answer. A lone ".\r\n" in front of a reply is
// skipped, for a server that also terminates its single-line replies.
func readResponse(conn net.Conn, br *bufio.Reader, timeout time.Duration) (string, error) {
	if err := conn.SetReadDeadline(time.Now().Add(timeout)); err != nil {
		return "", err
	}
	var sb strings.Builder
	total := 0
	for {
		line, err := readLineLimited(br, maxResponseBytes-total)
		total += len(line)
		if err != nil {
			return "", fmt.Errorf("incomplete server reply after %d bytes: %w", total, err)
		}
		if sb.Len() == 0 && line == ".\r\n" {
			continue
		}
		sb.WriteString(line)
		if line == ".\r\n" || sb.String()[0] != '-' {
			return sb.String(), nil
		}
	}
}

// --- misc helpers ---

func hexbits2hash(hexstr string) map[int]bool {
	n, _ := strconv.ParseUint(strings.TrimSpace(hexstr), 16, 64)
	h := map[int]bool{}
	for i := 0; i < 32; i++ {
		if n&(1<<uint(i)) != 0 {
			h[i+1] = true
		}
	}
	return h
}

func atoiDefault(s string, def int) int {
	if n, err := strconv.Atoi(strings.TrimSpace(s)); err == nil {
		return n
	}
	return def
}

func normalizeCRLF(b []byte) []byte {
	first := bytes.Index(b, []byte("\r\n"))
	if first < 0 {
		return b
	}
	out := make([]byte, 0, len(b))
	out = append(out, b[:first]...)
	for i := first; i < len(b); {
		if b[i] != '\r' {
			out = append(out, b[i])
			i++
			continue
		}
		j := i
		for j < len(b) && b[j] == '\r' {
			j++
		}
		if j < len(b) && b[j] == '\n' {
			out = append(out, '\n')
			i = j + 1
			continue
		}
		out = append(out, b[i:j]...)
		i = j
	}
	return out
}
