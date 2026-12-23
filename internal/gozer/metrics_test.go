package gozer

import (
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestMetricsEndpoint(t *testing.T) {
	srv := testServer(t, "tok", &fakeEngine{}, nil)

	// drive one /check and one /report so the counters move
	post(t, srv.URL, "/check", "tok", "From: a@b\r\n\r\nhi\r\n").Body.Close()
	post(t, srv.URL, "/report", "tok", "From: a@b\r\n\r\nhi\r\n").Body.Close()

	resp, err := http.Get(srv.URL + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("metrics status %d", resp.StatusCode)
	}
	b, _ := io.ReadAll(resp.Body)
	body := string(b)
	for _, want := range []string{
		"gozer_check_total 1",
		"gozer_report_total 1",
		"gozer_cache_coalesced_total 0",
		"gozer_backend_error_total{backend=\"dcc\"}",
		"gozer_latency_seconds_count 2",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("metrics missing %q\n%s", want, body)
		}
	}
}

func TestMetricsNilSafe(t *testing.T) {
	var m *Metrics
	// all helpers must be no-ops on a nil receiver
	m.inc(nil)
	m.incPath("/check")
	m.backendError("dcc")
	m.observe(0.1)
}

func TestSplitCommaList(t *testing.T) {
	if splitCommaList("  ") != nil {
		t.Error("blank -> nil")
	}
	got := splitCommaList("d1, d2 ,d3")
	if len(got) != 3 || got[0] != "d1" || got[2] != "d3" {
		t.Errorf("got %v", got)
	}
}

func TestLatencyHistogram(t *testing.T) {
	m := NewMetrics()
	for _, v := range []float64{.001, .005, .006, 10, 11, 100} {
		m.observe(v)
	}
	var b strings.Builder
	m.write(&b)
	for _, want := range []string{
		`_bucket{le="0.005"} 2`, `_bucket{le="0.01"} 3`, `_bucket{le="5"} 3`, `_bucket{le="10"} 4`,
		`_bucket{le="+Inf"} 6`, "_count 6\n", "_sum 121.012\n",
	} {
		if !strings.Contains(b.String(), "gozer_latency_seconds"+want) {
			t.Errorf("no %q in\n%s", want, b.String())
		}
	}
}
