package gozer

import (
	"bufio"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// The tests in this file go through the whole of gozer: a message comes in over HTTP
// and three servers on loopback see what gozer sends them. The clients have their own
// tests against sessions of the reference programs; here it is about the wiring.

// network records what a fake server received. down makes it silent.
type network struct {
	mu   sync.Mutex
	got  []string
	down bool
}

// add records a message and tells whether to answer it.
func (n *network) add(msg string) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.got = append(n.got, msg)
	return !n.down
}

func (n *network) setDown() {
	n.mu.Lock()
	n.down = true
	n.mu.Unlock()
}

// take returns what was received since the last call.
func (n *network) take() []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	got := n.got
	n.got = nil
	return got
}

// udpServer answers every packet with reply(packet).
func udpServer(t *testing.T, n *network, reply func(req []byte) []byte) string {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	go func() {
		buf := make([]byte, 4096)
		for {
			size, from, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			if n.add(string(buf[:size])) {
				_, _ = conn.WriteTo(reply(buf[:size]), from)
			}
		}
	}()
	return conn.LocalAddr().String()
}

// dccServer says that every checksum was seen count times.
func dccServer(t *testing.T, n *network, count uint32) string {
	return udpServer(t, n, func(req []byte) []byte {
		const header, signature = 24, 16
		sums := (len(req) - header - 4 - signature) / 18
		size := uint16(header + sums*8 + signature) // #nosec G115 -- a packet of 4096 bytes at most
		ans := make([]byte, size)
		binary.BigEndian.PutUint16(ans, size)
		ans[2], ans[3] = 12, 4 // protocol version, answer
		copy(ans[8:20], req[8:20])
		for i := range sums {
			binary.BigEndian.PutUint32(ans[header+i*8:], count)
		}
		return ans
	})
}

func pyzorServer(t *testing.T, n *network) string {
	return udpServer(t, n, func(req []byte) []byte {
		ans := "Code: 200\nDiag: OK\nPV: 2.1\nThread: " + pyzorField(string(req), "Thread") + "\n"
		if pyzorField(string(req), "Op") == "check" {
			ans += "Count: 42\nWL-Count: 1\n"
		}
		return []byte(ans + "\n")
	})
}

func pyzorField(packet, name string) string {
	for _, line := range strings.Split(packet, "\n") {
		if v, ok := strings.CutPrefix(line, name+": "); ok {
			return v
		}
	}
	return ""
}

// razorServer is discovery, catalogue and nomination server in one. It lists every
// signature and wants the text of a reported message.
func razorServer(t *testing.T, n *network) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	answer := func(msg string) string {
		rows := strings.Count(msg, "\r\n") - 1 // of a batch, which starts with "-"
		batch := func(row string) string {
			if msg[0] != '-' {
				return row + "\r\n"
			}
			return "-" + strings.Repeat(row+"\r\n", rows) + ".\r\n"
		}
		switch {
		case strings.Contains(msg, "pm=csl"):
			return "-csl=?\r\n" + ln.Addr().String() + "\r\n.\r\n"
		case strings.Contains(msg, "pm=nsl"):
			return "-nsl=?\r\n" + ln.Addr().String() + "\r\n.\r\n"
		case strings.Contains(msg, "pm=state"):
			return "-se=88&ac=50&bql=50&bqs=128&dre=4\r\n.\r\n"
		case strings.Contains(msg, "a=ai&"):
			return "achal=0123456789abcdef\r\n"
		case strings.Contains(msg, "a=auth&"):
			return "res=1\r\n"
		case strings.Contains(msg, "a=c&"):
			return batch("p=1&cf=100")
		case strings.Contains(msg, "message=*"):
			return "res=1\r\n"
		case strings.Contains(msg, "a=r&"):
			return batch("err=230")
		case strings.Contains(msg, "a=revoke&"):
			return batch("res=1")
		}
		return "err=202\r\n"
	}
	serve := func(conn net.Conn) {
		defer conn.Close()
		br := bufio.NewReader(conn)
		_, _ = io.WriteString(conn, "sn=C&srl=1&ep4=7542-10\r\n")
		for {
			msg, err := br.ReadString('\n')
			for err == nil && msg[0] == '-' && !strings.HasSuffix(msg, "\r\n.\r\n") {
				var line string
				line, err = br.ReadString('\n')
				msg += line
			}
			if err != nil || msg == "a=q\r\n" || !n.add(msg) {
				return
			}
			if _, err := io.WriteString(conn, answer(msg)); err != nil {
				return
			}
		}
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go serve(conn)
		}
	}()
	return ln.Addr().String()
}

const (
	e2eMail = "From: a@b.example\nTo: c@d.example\nSubject: cheap\n\n" +
		"Buy cheap pills now at http://pills.example.com/deal and save a lot of money today.\n"
	e2eDigest = "a59ca9efbf83c2b7b14004e3923756254f0efd2b" // by Pyzor 1.1.2
)

func TestEndToEnd(t *testing.T) {
	var dccNet, razorNet, pyzorNet network
	clearEnv(t)
	for name, value := range map[string]string{
		"GOZER_TOKEN": "tok", "GOZER_BACKEND_TIMEOUT": "3", "PYZOR_HOME": t.TempDir(), "RAZORHOME": t.TempDir(),
		"DCC_SERVERS": dccServer(t, &dccNet, 7), "GAZOR_DISCOVERY": razorServer(t, &razorNet),
		"GYZOR_SERVERS": pyzorServer(t, &pyzorNet), "GYZOR_USER": "bob", "GYZOR_KEY": "aa,bb",
		"RAZOR_USER": "carol", "RAZOR_PASS": "secret", "DCC_IDS": "/nonexistent",
	} {
		t.Setenv(name, value)
	}
	cfg := LoadConfig()
	cfg.LoadRazorIdentity()
	s, err := NewServer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(s)
	defer srv.Close()

	call := func(path, mail, want, cache string) {
		t.Helper()
		resp := post(t, srv.URL, path, "tok", mail)
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusOK || string(body) != want || resp.Header.Get("X-DRP-Cache") != cache {
			t.Errorf("%s: %d %s (cache %q)\nwant %s (cache %q)", path, resp.StatusCode, body, resp.Header.Get("X-DRP-Cache"), want, cache)
		}
	}
	// udp checks the one packet a network got.
	udp := func(name string, n *network, ok func(packet string) bool) {
		t.Helper()
		if got := n.take(); len(got) != 1 || !ok(got[0]) {
			t.Errorf("%s received %q", name, got)
		}
	}
	dccOp := func(op byte) func(string) bool { return func(p string) bool { return p[3] == op } }
	pyzorOp := func(op string) func(string) bool {
		return func(p string) bool {
			return pyzorField(p, "Op") == op && pyzorField(p, "Op-Digest") == e2eDigest &&
				pyzorField(p, "User") == "bob" && len(pyzorField(p, "Sig")) == 40
		}
	}
	razorGot := func(wants ...string) {
		t.Helper()
		got := strings.Join(razorNet.take(), "")
		for _, want := range wants {
			if absent, ok := strings.CutPrefix(want, "!"); ok && strings.Contains(got, absent) || !ok && !strings.Contains(got, want) {
				t.Errorf("razor: want %q in\n%q", want, got)
			}
		}
	}

	const verdict = `{"dcc":{"action":"unknown","bulk":7},"razor":{"hit":true},"pyzor":{"count":42,"wl":1}}`
	call("/check", e2eMail, verdict, "")
	udp("DCC", &dccNet, dccOp(3))
	udp("pyzor", &pyzorNet, pyzorOp("check"))
	razorGot("a=c&", "e=4", "e=8", "!a=r", "!cheap", "!a=ai&")

	call("/check", e2eMail, verdict, "hit")
	if n := len(dccNet.take()) + len(pyzorNet.take()) + len(razorNet.take()); n != 0 {
		t.Errorf("a cached verdict cost %d messages", n)
	}

	call("/report", e2eMail, `{"dcc":true,"razor":true,"pyzor":true}`, "")
	udp("DCC", &dccNet, dccOp(2))
	udp("pyzor", &pyzorNet, pyzorOp("report"))
	razorGot("user=carol", "a=auth&aresp=", "a=r&", "Buy cheap pills now", "!secret")

	call("/check", e2eMail, verdict, "") // the report made the cached verdict stale
	udp("DCC", &dccNet, dccOp(3))
	udp("pyzor", &pyzorNet, pyzorOp("check"))
	razorNet.take()

	call("/revoke", e2eMail, `{"dcc":null,"razor":true,"pyzor":true}`, "")
	udp("pyzor", &pyzorNet, pyzorOp("whitelist"))
	razorGot("a=revoke&", "!Buy cheap")
	if got := dccNet.take(); len(got) != 0 {
		t.Errorf("DCC has no revoke, but received %q", got)
	}

	// A message with hardly any text has no pyzor digest: pyzor is not asked, and the
	// verdict is complete all the same. DCC has no body checksum for it either.
	const noText = `{"dcc":{"action":"unknown","bulk":null},"razor":{"hit":true},"pyzor":{"count":0,"wl":0}}`
	call("/check", "From: a@b.example\n\nhi\n", noText, "")
	call("/check", "From: a@b.example\n\nhi\n", noText, "hit")
	if got := pyzorNet.take(); len(got) != 0 {
		t.Errorf("pyzor was asked for a message without text: %q", got)
	}
}

// Silent networks cost the budget once, give a harmless answer and are not cached.
func TestEndToEndOutage(t *testing.T) {
	var dccNet, razorNet, pyzorNet network
	const budget = 500 * time.Millisecond
	cfg := &Config{
		Token: "tok", MaxConcurrent: 4, CacheTTL: time.Minute, BackendTimeout: budget, PyzorHome: t.TempDir(),
		DCCServers: dccServer(t, &dccNet, dccTgtsMany), RazorDiscovery: razorServer(t, &razorNet), PyzorServers: pyzorServer(t, &pyzorNet),
		RazorUser: "carol", RazorPass: "secret",
	}
	s, err := NewServer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	dccNet.setDown()
	pyzorNet.setDown()
	do := func(path string) (string, time.Duration) {
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(e2eMail))
		req.Header.Set("X-DRP-Token", "tok")
		rec := httptest.NewRecorder()
		start := time.Now()
		s.ServeHTTP(rec, req)
		return rec.Body.String(), time.Since(start)
	}
	for range 2 {
		got, took := do("/check")
		if want := `{"dcc":{"action":"unknown","bulk":null},"razor":{"hit":true},"pyzor":{"count":0,"wl":0}}`; got != want {
			t.Errorf("%s\nwant %s", got, want)
		}
		if took > 2*budget {
			t.Errorf("a budget of %s took %s", budget, took)
		}
	}
	if m := s.metrics; m.backendErr.dcc != 2 || m.backendErr.pyzor != 2 || m.backendErr.razor != 0 || m.cacheHit != 0 {
		t.Errorf("errors %+v, %d cache hits", m.backendErr, m.cacheHit)
	}
	razorNet.setDown()
	if got, _ := do("/report"); got != `{"dcc":false,"razor":false,"pyzor":false}` {
		t.Errorf("report: %s", got)
	}
}
