package gozer

import (
	"strconv"
	"testing"
	"time"
)

func BenchmarkMemCacheHit(b *testing.B) {
	c := newMemCache(4096, 5*time.Minute)
	put(c, "key", []byte(`{"cached":true}`))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, ok := get(c, "key"); !ok {
			b.Fatal("unexpected miss")
		}
	}
}

func BenchmarkMemCachePutAtCapacity(b *testing.B) {
	c := newMemCache(4096, 5*time.Minute)
	for i := 0; i < c.size; i++ {
		put(c, strconv.Itoa(i), []byte(`{"cached":true}`))
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		put(c, "new-"+strconv.Itoa(i), []byte(`{"cached":true}`))
	}
}
