package gozer

import (
	"bytes"
	"context"
	"net/url"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
)

// startRedis runs a real redis-server on a Unix socket and returns its URL and a way
// to stop it. CI has to have it; elsewhere the test is skipped.
func startRedis(t *testing.T) (redisURL string, stop func()) {
	t.Helper()
	bin, err := exec.LookPath("redis-server")
	if err != nil {
		t.Skip("redis-server not installed")
	}
	socket := filepath.Join(t.TempDir(), "redis.sock")
	cmd := exec.Command(bin, "--save", "", "--appendonly", "no", "--port", "0", // #nosec G204 -- test
		"--unixsocket", socket, "--unixsocketperm", "700")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("start redis-server: %v", err)
	}
	stop = func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}
	t.Cleanup(stop)
	redisURL = (&url.URL{Scheme: "unix", Path: socket}).String()
	probe := redis.NewClient(&redis.Options{Network: "unix", Addr: socket})
	defer probe.Close()
	for deadline := time.Now().Add(5 * time.Second); probe.Ping(context.Background()).Err() != nil; {
		if time.Now().After(deadline) {
			t.Fatalf("redis-server did not become ready: %s", stderr.String())
		}
		time.Sleep(10 * time.Millisecond)
	}
	return redisURL, stop
}

// scanner is the cache of one gozer that shares Redis with others.
func scanner(t *testing.T, redisURL string) *redisCache {
	t.Helper()
	cfg := &Config{RedisURL: redisURL, RedisPrefix: "test:", CacheTTL: time.Minute, CacheSize: 8, BackendTimeout: time.Second}
	c, ok := NewCache(cfg, t.Logf, NewMetrics()).(*redisCache)
	if !ok {
		t.Fatal("no Redis cache")
	}
	t.Cleanup(func() { _ = c.rdb.Close() })
	return c
}

const (
	oldVerdict = `{"dcc":{"action":"unknown","bulk":1},"razor":{"hit":false},"pyzor":{"count":0,"wl":0}}`
	newVerdict = `{"dcc":{"action":"reject","bulk":2},"razor":{"hit":true},"pyzor":{"count":9,"wl":0}}`
)

func wantValue(t *testing.T, c Cache, want string) {
	t.Helper()
	if v, ok := get(c, "key"); string(v) != want || ok != (want != "") {
		t.Errorf("cache has %q, %t; want %q", v, ok, want)
	}
}

func TestRedisSharesVerdictsAndReports(t *testing.T) {
	redisURL, _ := startRedis(t)
	a, b := scanner(t, redisURL), scanner(t, redisURL)
	put(a, "key", []byte(oldVerdict))
	wantValue(t, a, oldVerdict)
	wantValue(t, b, oldVerdict)

	// A check on b that began before the report on a must not undo it.
	b.rdb.Del(context.Background(), b.prefix+"key")
	_, early, _ := b.Get("key")
	a.Delete("key")
	wantValue(t, a, "")
	wantValue(t, b, "")
	b.Put("key", []byte(oldVerdict), early)
	wantValue(t, a, "")
	wantValue(t, b, "")

	// Nor may one that began between two reports.
	_, between, _ := b.Get("key")
	a.Delete("key")
	b.Put("key", []byte(oldVerdict), between)
	wantValue(t, b, "")

	put(b, "key", []byte(newVerdict))
	wantValue(t, a, newVerdict)
	if ttl := a.rdb.PTTL(context.Background(), a.prefix+"key").Val(); ttl <= 50*time.Second || ttl > time.Minute {
		t.Errorf("verdict expires in %s", ttl)
	}
}

// A deletion mark has to outlive the checks that began before it.
func TestRedisMarkOutlivesChecks(t *testing.T) {
	redisURL, _ := startRedis(t)
	c, err := newRedisCache(&Config{RedisURL: redisURL, CacheTTL: time.Second, BackendTimeout: 30 * time.Second}, newMemCache(8, time.Second))
	if err != nil {
		t.Fatal(err)
	}
	defer c.rdb.Close()
	c.Delete("key")
	if ttl := c.rdb.PTTL(context.Background(), c.prefix+"key").Val(); ttl <= 50*time.Second {
		t.Errorf("the mark expires in %s, a check can take 30 s", ttl)
	}
}

func TestRedisIgnoresForeignValues(t *testing.T) {
	redisURL, _ := startRedis(t)
	c := scanner(t, redisURL)
	// An older gozer on the same Redis would take a mark for a verdict, so it must not
	// see the keys of this one, nor the other way round.
	c.rdb.Set(context.Background(), "test:key", oldVerdict, 0)
	wantValue(t, c, "")
	for _, bad := range []string{"", "x", "{}", `{"dcc":{"action":""}}`, "<html>", "null", "[]"} {
		if err := c.rdb.Set(context.Background(), c.prefix+"key", bad, 0).Err(); err != nil {
			t.Fatal(err)
		}
		wantValue(t, c, "")
		put(c, "key", []byte(newVerdict)) // repairs it
		wantValue(t, c, newVerdict)
	}
}

// While Redis is away the scanner uses its own memory. A report in that time still
// counts when Redis is back with the old verdict.
func TestRedisOutage(t *testing.T) {
	redisURL, _ := startRedis(t)
	c := scanner(t, redisURL)
	put(c, "key", []byte(oldVerdict))
	put(c, "other", []byte(oldVerdict))
	_, early, _ := c.Get("absent")

	good := c.rdb
	dead := redis.NewClient(&redis.Options{Network: "unix", Addr: filepath.Join(t.TempDir(), "none"), MaxRetries: -1})
	defer dead.Close()
	c.rdb = dead
	c.Delete("key")
	if c.redisAllowed() {
		t.Fatal("the circuit stays closed after a failure")
	}
	wantValue(t, c, "")
	put(c, "key", []byte(oldVerdict)) // the mark is still owed: store nothing
	wantValue(t, c, "")
	c.Put("absent", []byte(newVerdict), early)
	if v, _, ok := c.Local("absent"); !ok || string(v) != newVerdict {
		t.Errorf("no verdict from memory during the outage: %q, %t", v, ok)
	}

	c.redisSucceeded() // the pause is over, but Redis is not back
	wantValue(t, c, "")
	c.rdb = good
	c.redisSucceeded()
	wantValue(t, c, "") // Redis still had the verdict from before the report
	if stored := good.Get(context.Background(), c.prefix+"key").Val(); !strings.HasPrefix(stored, deletedMark) {
		t.Errorf("Redis still has %q", stored)
	}
	if v, _, ok := c.Local("absent"); ok {
		t.Errorf("still uses its own copy, which a report elsewhere does not reach: %q", v)
	}
	put(c, "key", []byte(newVerdict))
	wantValue(t, c, newVerdict)
	if v, ok := get(c, "other"); !ok || string(v) != oldVerdict {
		t.Errorf("another key was affected: %q, %t", v, ok)
	}
}

func TestRedisURLErrorHidesPassword(t *testing.T) {
	var logged strings.Builder
	cfg := &Config{RedisURL: "redis://user:XYZZY@host:port/", CacheTTL: time.Minute, CacheSize: 8}
	c := NewCache(cfg, func(format string, a ...any) { logged.WriteString(logLine(format, a...)) }, nil)
	if _, ok := c.(*memCache); !ok {
		t.Errorf("fallback is %T", c)
	}
	if !strings.Contains(logged.String(), "GOZER_REDIS_URL") || strings.Contains(logged.String(), "XYZZY") {
		t.Errorf("log: %q", logged.String())
	}
}
