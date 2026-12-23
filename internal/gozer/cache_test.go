package gozer

import (
	"testing"
	"time"
)

func get(c Cache, key string) ([]byte, bool) {
	v, _, ok := c.Get(key)
	return v, ok
}

func put(c Cache, key string, val []byte) {
	_, t, _ := c.Get(key)
	c.Put(key, val, t)
}

func TestMemCacheHitMiss(t *testing.T) {
	c := newMemCache(16, time.Minute)
	if _, ok := get(c, "k"); ok {
		t.Fatal("empty cache should miss")
	}
	put(c, "k", []byte("v"))
	v, ok := get(c, "k")
	if !ok || string(v) != "v" {
		t.Fatalf("expected hit v, got %q ok=%v", v, ok)
	}
}

func TestMemCacheExpiry(t *testing.T) {
	c := newMemCache(16, 20*time.Millisecond)
	put(c, "k", []byte("v"))
	time.Sleep(40 * time.Millisecond)
	if _, ok := get(c, "k"); ok {
		t.Fatal("entry should have expired")
	}
}

func TestMemCacheEviction(t *testing.T) {
	c := newMemCache(2, time.Minute)
	put(c, "a", []byte("1"))
	put(c, "b", []byte("2"))
	if _, ok := get(c, "a"); !ok {
		t.Fatal("expected a hit")
	}
	put(c, "c", []byte("3")) // forces eviction back under cap of 2

	if len(c.d) > 2 {
		t.Fatalf("cache exceeded cap: %d entries", len(c.d))
	}
	if _, ok := get(c, "c"); !ok {
		t.Error("newest entry c should survive")
	}
	if _, ok := get(c, "b"); ok {
		t.Error("least-recently-used entry b should have been evicted")
	}
}

func TestMemCacheRefreshAtCapacity(t *testing.T) {
	c := newMemCache(2, time.Minute)
	put(c, "a", []byte("1"))
	put(c, "b", []byte("2"))
	put(c, "b", []byte("updated"))
	if _, ok := get(c, "a"); !ok {
		t.Error("refreshing b must not evict a")
	}
	if got, ok := get(c, "b"); !ok || string(got) != "updated" {
		t.Errorf("refreshed b = %q, %t", got, ok)
	}
}

func TestNewCacheDisabled(t *testing.T) {
	cfg := &Config{CacheTTL: 0}
	if NewCache(cfg, func(string, ...any) {}, nil) != nil {
		t.Fatal("TTL<=0 must disable caching")
	}
}

func TestNewCacheMemory(t *testing.T) {
	cfg := &Config{CacheTTL: time.Minute, CacheSize: 8}
	c := NewCache(cfg, func(string, ...any) {}, nil)
	if _, ok := c.(*memCache); !ok {
		t.Fatalf("expected *memCache, got %T", c)
	}
}

// A check that began before a report must not store what it found.
func TestMemCacheDeleteVoidsEarlierTickets(t *testing.T) {
	c := newMemCache(2, time.Minute)
	_, before, _ := c.Get("k")
	c.Delete("k")
	c.Put("k", []byte("old"), before)
	if v, ok := get(c, "k"); ok {
		t.Fatalf("a verdict from before the report came back: %q", v)
	}
	_, gen, _ := c.Local("k")
	if gen == before.gen {
		t.Error("Local does not show that the key was deleted")
	}
	put(c, "k", []byte("new"))
	if v, ok := get(c, "k"); !ok || string(v) != "new" {
		t.Errorf("after the report: %q, %t", v, ok)
	}
}
