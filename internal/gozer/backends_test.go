package gozer

import (
	"encoding/binary"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/myguard-labs/gazor/razor"
	"github.com/myguard-labs/gdcc/dcc"
	"github.com/myguard-labs/gyzor/pyzor"
)

// DCC target sentinels (include/dcc_proto.h).
const (
	dccTgtsMany = 0x00fffff0 // DCC_TGTS_TOO_MANY ("many")
	dccTgtsOK   = 0x00fffff1 // DCC_TGTS_OK (whitelisted)
)

// fakeDCC answers DCC queries on UDP, echoing the transaction id and replying to
// every queried checksum with cur (silent = never reply, a black hole).
func fakeDCC(t *testing.T, silent bool, cur uint32) (port int, stop func()) {
	t.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		buf := make([]byte, 2048)
		for {
			_ = conn.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
			n, ra, err := conn.ReadFromUDP(buf)
			select {
			case <-done:
				return
			default:
			}
			if err != nil || n < 28 || silent {
				continue
			}
			ncks := (n - 24 - 4 - 16) / 18
			ans := make([]byte, 24+ncks*8+16)
			binary.BigEndian.PutUint16(ans[0:2], uint16(len(ans))) // #nosec G115 -- answer length is small and bounded
			ans[2] = 12                                            // pkt_vers
			ans[3] = 4                                             // DCC_OP_ANSWER
			copy(ans[8:20], buf[8:20])
			for i := 0; i < ncks; i++ {
				binary.BigEndian.PutUint32(ans[24+i*8:], cur)
			}
			_, _ = conn.WriteToUDP(ans, ra)
		}
	}()
	return conn.LocalAddr().(*net.UDPAddr).Port, func() { close(done); _ = conn.Close() }
}

func dccBackend(port int) *Backends {
	return &Backends{
		cfg:  &Config{BackendTimeout: 2 * time.Second},
		dcc:  &dcc.Client{Servers: []dcc.Server{{Host: "127.0.0.1", Port: port}}, Timeout: 2 * time.Second},
		logf: func(string, ...any) {},
	}
}

const dccProbe = "From: a@b.c\r\nMessage-ID: <x@y>\r\n\r\n" +
	"The quick brown fox jumps over the lazy dog while the cat watches today here.\r\n"

func TestCheckDCCMany(t *testing.T) {
	port, stop := fakeDCC(t, false, dccTgtsMany)
	defer stop()
	r, healthy := dccBackend(port).checkDCC([]byte(dccProbe))
	if !healthy {
		t.Fatal("live DCC result marked unhealthy")
	}
	if r.Action != "reject" {
		t.Errorf("many should reject, got %q", r.Action)
	}
	if r.Bulk == nil || *r.Bulk != dccTgtsMany {
		t.Errorf("bulk count: %v", r.Bulk)
	}
}

func TestCheckDCCAccept(t *testing.T) {
	port, stop := fakeDCC(t, false, dccTgtsOK)
	defer stop()
	r, healthy := dccBackend(port).checkDCC([]byte(dccProbe))
	if !healthy {
		t.Fatal("live DCC result marked unhealthy")
	}
	if r.Action != "accept" {
		t.Errorf("whitelist should accept, got %q", r.Action)
	}
	if r.Bulk != nil {
		t.Errorf("accept should have nil bulk, got %v", r.Bulk)
	}
}

func TestCheckDCCCountBelowMany(t *testing.T) {
	for _, cur := range []uint32{0, 5, 130000, dccTgtsMany - 1} {
		t.Run(strconv.FormatUint(uint64(cur), 10), func(t *testing.T) {
			port, stop := fakeDCC(t, false, cur)
			defer stop()
			r, healthy := dccBackend(port).checkDCC([]byte(dccProbe))
			if !healthy {
				t.Fatal("live DCC result marked unhealthy")
			}
			if r.Action != "unknown" {
				t.Errorf("count below many should be unknown, got %q", r.Action)
			}
			if r.Bulk == nil {
				t.Fatalf("bulk = nil, want %d", cur)
			}
			if *r.Bulk != int(cur) {
				t.Errorf("bulk = %d, want %d", *r.Bulk, cur)
			}
		})
	}
}

// A message without a body has no body checksum, so there is no count to report.
func TestCheckDCCNoBodyCount(t *testing.T) {
	port, stop := fakeDCC(t, false, 5)
	defer stop()
	r, healthy := dccBackend(port).checkDCC([]byte("From: a@b.c\r\nMessage-ID: <x@y>\r\n\r\n"))
	if !healthy {
		t.Fatal("live DCC result marked unhealthy")
	}
	if r.Action != "unknown" || r.Bulk != nil {
		t.Errorf("no body checksum should be unknown/nil, got %q/%v", r.Action, r.Bulk)
	}
}

func TestCheckDCCError(t *testing.T) {
	// 127.0.0.1:1 refuses; a short timeout keeps the test fast.
	b := &Backends{
		cfg:  &Config{BackendTimeout: 300 * time.Millisecond},
		dcc:  &dcc.Client{Servers: []dcc.Server{{Host: "127.0.0.1", Port: 1}}, Timeout: 300 * time.Millisecond},
		logf: func(string, ...any) {},
	}
	r, healthy := b.checkDCC([]byte(dccProbe))
	if healthy {
		t.Fatal("failed DCC result marked healthy")
	}
	if r.Action != "unknown" || r.Bulk != nil {
		t.Errorf("backend error should be unknown/nil, got %q/%v", r.Action, r.Bulk)
	}
}

func TestReportDCC(t *testing.T) {
	port, stop := fakeDCC(t, false, 0)
	defer stop()
	if v := dccBackend(port).reportDCC([]byte(dccProbe)); v == nil || !*v {
		t.Errorf("report to a live server should be true, got %v", v)
	}
}

func TestReportRazorNoIdentity(t *testing.T) {
	b := &Backends{cfg: &Config{BackendTimeout: time.Second}, logf: func(string, ...any) {}}
	if b.HasRazorIdentity() {
		t.Fatal("no identity expected")
	}
	if b.reportRazor(nil) || b.revokeRazor(nil) {
		t.Error("report/revoke without identity must be false (no network call)")
	}
}

func TestParseServers(t *testing.T) {
	const spec = "a.example, b.example:1234 ,[::1]:99,::1,[2001:db8::1],192.0.2.1,"
	want := []pyzor.Server{
		{Host: "a.example", Port: 24441}, {Host: "b.example", Port: 1234}, {Host: "::1", Port: 99},
		{Host: "::1", Port: 24441}, {Host: "2001:db8::1", Port: 24441}, {Host: "192.0.2.1", Port: 24441},
	}
	got, err := parsePyzorServers(spec)
	if err != nil || !slices.Equal(got, want) {
		t.Errorf("pyzor: %v, %v", got, err)
	}
	dccGot, err := parseDCCServers(spec)
	if err != nil || len(dccGot) != len(want) {
		t.Fatalf("DCC: %v, %v", dccGot, err)
	}
	for i, s := range dccGot {
		port := want[i].Port
		if port == 24441 {
			port = 6277
		}
		if s != (dcc.Server{Host: want[i].Host, Port: port}) {
			t.Errorf("DCC %d: %+v", i, s)
		}
	}
	for _, spec := range []string{"", " ", ","} {
		if got, err := parsePyzorServers(spec); got != nil || err != nil {
			t.Errorf("%q: %v, %v", spec, got, err)
		}
	}
	for _, spec := range []string{"a:typo", "a:0", "a:65536", "a:", ":1", "good:1,bad:x", "[::1", "a b"} {
		if got, err := parsePyzorServers(spec); err == nil {
			t.Errorf("pyzor accepts %q: %v", spec, got)
		}
		if got, err := parseDCCServers(spec); err == nil {
			t.Errorf("DCC accepts %q: %v", spec, got)
		}
	}
}

func TestNewBackendsRefusesBadConfig(t *testing.T) {
	for want, cfg := range map[string]Config{
		"pyzor servers":   {PyzorServers: "a:x"},
		"DCC servers":     {DCCServers: "a:x"},
		"go together":     {PyzorUser: "bob"},
		"GYZOR_USER and":  {PyzorKey: "aa"},
		"pyzor account: ": {PyzorUser: "b\u00f6b", PyzorKey: "aa"},
	} {
		if _, err := NewBackends(&cfg, nil, nil); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%+v: %v, want %q", cfg, err, want)
		}
		if _, err := NewServer(&cfg); err == nil {
			t.Errorf("NewServer accepts %+v", cfg)
		}
	}
}

// A broken file in PyzorHome stops Pyzor, not the other networks.
func TestBrokenPyzorHome(t *testing.T) {
	home := t.TempDir()
	if err := os.WriteFile(filepath.Join(home, "servers"), []byte("not a server\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	port, stop := fakeDCC(t, false, 5)
	defer stop()
	var logged []string
	m := NewMetrics()
	b, err := NewBackends(&Config{
		PyzorHome: home, DCCServers: "127.0.0.1:" + strconv.Itoa(port), BackendTimeout: 2 * time.Second,
	}, func(format string, a ...any) { logged = append(logged, logLine(format, a...)) }, m)
	if err != nil {
		t.Fatal(err)
	}
	if len(logged) != 1 || !strings.Contains(logged[0], "pyzor is OFF") {
		t.Errorf("log: %q", logged)
	}
	if r, healthy := b.checkPyzor([]byte(dccProbe)); healthy || r != (PyzorResult{}) || m.backendErr.pyzor != 1 {
		t.Errorf("pyzor: %+v, healthy=%t, %d errors", r, healthy, m.backendErr.pyzor)
	}
	if r, healthy := b.checkDCC([]byte(dccProbe)); !healthy || r.Bulk == nil || *r.Bulk != 5 {
		t.Errorf("DCC: %+v, healthy=%t", r, healthy)
	}
}

// Failed reports are errors of their network; what was not attempted is not.
func TestFeedbackErrorsAreCounted(t *testing.T) {
	m := NewMetrics()
	b, err := NewBackends(&Config{
		PyzorServers: "127.0.0.1:1", DCCServers: "127.0.0.1:1", RazorDiscovery: "127.0.0.1:1", BackendTimeout: 300 * time.Millisecond,
	}, nil, m)
	if err != nil {
		t.Fatal(err)
	}
	if r := b.Report([]byte(dccProbe)); r.DCC == nil || *r.DCC || r.Razor || r.Pyzor {
		t.Errorf("report: %+v", r)
	}
	if e := m.backendErr; e.dcc != 1 || e.razor != 0 || e.pyzor != 1 {
		t.Errorf("without a razor identity: %+v", e)
	}
	b.ident = &razor.Identity{User: "u", Pass: "p"}
	b.Report([]byte(dccProbe))
	b.Revoke([]byte(dccProbe))
	if e := m.backendErr; e.dcc != 2 || e.razor != 2 || e.pyzor != 3 {
		t.Errorf("with one: %+v", e)
	}
	b.Revoke([]byte("Subject: x\n\n\n")) // nothing for pyzor to report
	if m.backendErr.pyzor != 3 {
		t.Errorf("a message without text counts as an error of pyzor")
	}
}

// The recovery of a backend panic must not panic itself without metrics.
func TestBackendPanicWithoutMetrics(t *testing.T) {
	b, err := NewBackends(&Config{}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	ran := false
	b.runParallel(func() { panic("one") }, func() { panic("two") }, func() { ran = true })
	if !ran {
		t.Error("a panic stopped the other backends")
	}
}
