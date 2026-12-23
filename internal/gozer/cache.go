package gozer

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"sync"
	"time"

	"github.com/redis/go-redis/v9"
)

// Cache is the /check verdict cache, keyed on sha256(body). /report and /revoke
// are never cached; they delete the verdict of their message, after which a check
// that began earlier can no longer store what it found. Two implementations exist:
// an in-process TTL+LRU map (default) and Redis, shared by distributed scanners.
type Cache interface {
	// Local looks in this process only. gen changes when this process deletes the
	// key, so checks before and after a report can be told apart.
	Local(key string) (val []byte, gen uint64, ok bool)
	// Get returns the live verdict, or the ticket that Put needs to store one.
	Get(key string) (val []byte, t ticket, ok bool)
	// Put stores a verdict, unless the key was deleted since Get gave out t.
	Put(key string, val []byte, t ticket)
	// Delete invalidates a key so a stale /check verdict cannot survive a
	// /report or /revoke of the same message.
	Delete(key string)
}

// ticket is the state of a key at the time of a cache miss.
type ticket struct {
	gen    uint64 // generation of the key in this process
	shared bool   // Redis answered
	stored string // what Redis had: "", a deletion mark, or something unusable
}

// NewCache builds the cache backend for cfg. It returns nil (caching disabled)
// when CacheTTL <= 0. A Redis backend is used when RedisURL is set; if Redis
// cannot be initialised gozer logs and falls back to the in-process cache,
// so a misconfigured Redis never disables /check.
func NewCache(cfg *Config, logf func(string, ...any), m *Metrics) Cache {
	if cfg.CacheTTL <= 0 {
		return nil
	}
	mem := newMemCache(cfg.CacheSize, cfg.CacheTTL)
	if cfg.RedisURL == "" {
		return mem
	}
	rc, err := newRedisCache(cfg, mem)
	if err != nil {
		// Not the error itself: it quotes the URL, which can hold a password.
		logf("GOZER_REDIS_URL is not a valid Redis URL; using the in-memory cache")
		return mem
	}
	rc.metrics = m
	return rc
}

// memCache is a size-bounded TTL cache with O(1) lookup, refresh and LRU
// eviction. Expired entries are removed on lookup or when they reach the LRU
// tail.
type memCache struct {
	mu   sync.Mutex
	d    map[string]*memEntry
	head *memEntry
	tail *memEntry
	size int
	ttl  time.Duration
	gens [256]uint64 // number of deletions, by first byte of the key
}

type memEntry struct {
	key        string
	exp        time.Time
	data       []byte
	prev, next *memEntry
}

func newMemCache(size int, ttl time.Duration) *memCache {
	if size <= 0 {
		size = 4096
	}
	return &memCache{
		d:    make(map[string]*memEntry, size),
		size: size,
		ttl:  ttl,
	}
}

func (c *memCache) gen(key string) *uint64 {
	if key == "" {
		return &c.gens[0]
	}
	return &c.gens[key[0]]
}

func (c *memCache) Local(key string) ([]byte, uint64, bool) {
	v, t, ok := c.Get(key)
	return v, t.gen, ok
}

func (c *memCache) Get(key string) ([]byte, ticket, bool) {
	now := time.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	t := ticket{gen: *c.gen(key)}
	e, ok := c.d[key]
	if !ok {
		return nil, t, false
	}
	if now.After(e.exp) {
		c.remove(e)
		return nil, t, false
	}
	c.moveToFront(e)
	return e.data, t, true
}

func (c *memCache) Put(key string, val []byte, t ticket) {
	now := time.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	if t.gen != *c.gen(key) {
		return
	}
	if e, ok := c.d[key]; ok {
		e.exp = now.Add(c.ttl)
		e.data = val
		c.moveToFront(e)
		return
	}
	if len(c.d) >= c.size {
		if c.tail != nil {
			c.remove(c.tail)
		}
	}
	e := &memEntry{key: key, exp: now.Add(c.ttl), data: val}
	c.d[key] = e
	c.pushFront(e)
}

func (c *memCache) Delete(key string) {
	c.mu.Lock()
	*c.gen(key)++
	if e, ok := c.d[key]; ok {
		c.remove(e)
	}
	c.mu.Unlock()
}

func (c *memCache) pushFront(e *memEntry) {
	e.prev = nil
	e.next = c.head
	if c.head != nil {
		c.head.prev = e
	} else {
		c.tail = e
	}
	c.head = e
}

func (c *memCache) moveToFront(e *memEntry) {
	if e == c.head {
		return
	}
	c.unlink(e)
	c.pushFront(e)
}

func (c *memCache) remove(e *memEntry) {
	c.unlink(e)
	delete(c.d, e.key)
}

func (c *memCache) unlink(e *memEntry) {
	if e.prev != nil {
		e.prev.next = e.next
	} else {
		c.head = e.next
	}
	if e.next != nil {
		e.next.prev = e.prev
	} else {
		c.tail = e.prev
	}
	e.prev = nil
	e.next = nil
}

// redisCache keeps the verdicts in Redis, so that a report on one scanner counts for
// all of them. The in-process cache only takes over while Redis fails: any error
// degrades to a miss there, and then to a direct backend call.
//
// Delete does not remove the value but replaces it by a mark, unique to that
// deletion. A check stores its verdict only if Redis still holds what the check
// found there, so one that began before the report cannot undo it.
type redisCache struct {
	rdb     *redis.Client
	local   *memCache // while Redis fails
	prefix  string
	ttl     time.Duration
	markTTL time.Duration
	metrics *Metrics // optional; nil-safe (Redis error/circuit counters)

	stateMu    sync.Mutex
	retryAfter time.Time
	unmarked   map[string]time.Time // deletions that Redis missed, until when they matter
}

const (
	redisOpTimeout  = 100 * time.Millisecond
	redisRetryDelay = 5 * time.Second

	// redisFormat is part of the key: other versions of gozer store other values.
	redisFormat = "2:"
	// deletedMark starts a deletion mark. No JSON text starts with it.
	deletedMark = "!"
)

// putScript stores ARGV[2] if the key still holds ARGV[1] ("" for nothing).
const putScript = `if (redis.call('GET', KEYS[1]) or '') ~= ARGV[1] then return 0 end
redis.call('SET', KEYS[1], ARGV[2], 'PX', ARGV[3])
return 1`

func newRedisCache(cfg *Config, local *memCache) (*redisCache, error) {
	opt, err := redis.ParseURL(cfg.RedisURL)
	if err != nil {
		return nil, err
	}
	// Redis is only a cache. Keep its budget far below backend latency and open
	// a short circuit after failures so an outage cannot tax every message.
	opt.DialTimeout = redisOpTimeout
	opt.ReadTimeout = redisOpTimeout
	opt.WriteTimeout = redisOpTimeout
	return &redisCache{
		rdb:    redis.NewClient(opt),
		local:  local,
		prefix: cfg.RedisPrefix + redisFormat,
		ttl:    cfg.CacheTTL,
		// A mark has to outlive every check that began before it.
		markTTL:  max(cfg.CacheTTL, 2*cfg.BackendTimeout),
		unmarked: make(map[string]time.Time),
	}, nil
}

func (c *redisCache) Local(key string) ([]byte, uint64, bool) {
	v, gen, ok := c.local.Local(key)
	if c.redisAllowed() {
		return nil, gen, false // another scanner may have deleted it
	}
	return v, gen, ok
}

func (c *redisCache) Get(key string) ([]byte, ticket, bool) {
	v, t, ok := c.local.Get(key)
	if !c.redisAllowed() || (c.isUnmarked(key) && !c.mark(key)) {
		return v, t, ok
	}
	ctx, cancel := context.WithTimeout(context.Background(), redisOpTimeout)
	defer cancel()
	stored, err := c.rdb.Get(ctx, c.prefix+key).Result()
	if err != nil && !errors.Is(err, redis.Nil) {
		c.redisFailed()
		return v, t, ok
	}
	c.redisSucceeded()
	if !validVerdict(stored) {
		t.shared, t.stored = true, stored
		return nil, t, false
	}
	return []byte(stored), t, true
}

// validVerdict keeps marks and anything else in Redis away from the client.
func validVerdict(s string) bool {
	var v Verdict
	return json.Unmarshal([]byte(s), &v) == nil && v.DCC.Action != ""
}

func (c *redisCache) Put(key string, val []byte, t ticket) {
	if c.isUnmarked(key) {
		return
	}
	if !t.shared || !c.redisAllowed() {
		c.local.Put(key, val, t)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), redisOpTimeout)
	defer cancel()
	if err := c.rdb.Eval(ctx, putScript, []string{c.prefix + key}, t.stored, val, max(c.ttl.Milliseconds(), 1)).Err(); err != nil {
		c.redisFailed()
		c.local.Put(key, val, t)
		return
	}
	c.redisSucceeded()
}

func (c *redisCache) Delete(key string) {
	c.local.Delete(key)
	now := time.Now()
	c.stateMu.Lock()
	for k, until := range c.unmarked {
		if now.After(until) {
			delete(c.unmarked, k)
		}
	}
	c.unmarked[key] = now.Add(c.markTTL)
	c.stateMu.Unlock()
	c.mark(key)
}

// mark deletes key in Redis. When that fails the key stays in unmarked, and this
// process does not use what Redis has for it.
func (c *redisCache) mark(key string) bool {
	c.stateMu.Lock()
	until := c.unmarked[key]
	c.stateMu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), redisOpTimeout)
	defer cancel()
	if err := c.rdb.Set(ctx, c.prefix+key, deletedMark+rand.Text(), c.markTTL).Err(); err != nil {
		c.redisFailed()
		return false
	}
	c.stateMu.Lock()
	if c.unmarked[key].Equal(until) { // else there was a later deletion
		delete(c.unmarked, key)
	}
	c.stateMu.Unlock()
	c.redisSucceeded()
	return true
}

func (c *redisCache) isUnmarked(key string) bool {
	c.stateMu.Lock()
	defer c.stateMu.Unlock()
	until, ok := c.unmarked[key]
	return ok && time.Now().Before(until)
}

func (c *redisCache) redisAllowed() bool {
	c.stateMu.Lock()
	allowed := !time.Now().Before(c.retryAfter)
	c.stateMu.Unlock()
	return allowed
}

func (c *redisCache) redisFailed() {
	c.stateMu.Lock()
	wasClosed := c.retryAfter.IsZero()
	c.retryAfter = time.Now().Add(redisRetryDelay)
	c.stateMu.Unlock()
	if c.metrics != nil {
		c.metrics.inc(&c.metrics.redisError)
		if wasClosed {
			c.metrics.inc(&c.metrics.redisCircuit) // count each outage onset
		}
	}
}

func (c *redisCache) redisSucceeded() {
	c.stateMu.Lock()
	c.retryAfter = time.Time{}
	c.stateMu.Unlock()
}
