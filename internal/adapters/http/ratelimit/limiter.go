// Package ratelimit is an in-memory token-bucket limiter keyed by an opaque string.
// It has no dependencies and keeps memory bounded by evicting idle keys.
package ratelimit

import (
	"math"
	"sync"
	"time"
)

// idleTTL is how long a key may stay unused before it is forgotten. A forgotten key
// starts again with a full bucket, which is what an idle client would have anyway.
const idleTTL = 10 * time.Minute

type bucket struct {
	tokens float64
	last   time.Time
}

// Limiter allows `rate` events per second with bursts of up to `burst`, per key.
// A Limiter with rate <= 0 allows everything. Safe for concurrent use.
type Limiter struct {
	rate  float64
	burst float64
	now   func() time.Time

	// maxKeys bounds the number of tracked keys; 0 means unbounded. A limiter keyed
	// by client-supplied values (see NewBounded) needs it.
	maxKeys int

	mu        sync.Mutex
	buckets   map[string]*bucket
	lastSweep time.Time
}

// New returns a limiter. rate <= 0 disables it.
func New(rate float64, burst int) *Limiter {
	return newWithClock(rate, burst, time.Now)
}

// NewBounded returns a limiter that tracks at most maxKeys keys. It is meant for
// keys an unauthenticated caller chooses: when the table is full after idle
// eviction, one arbitrary tracked key is forgotten to make room, so memory stays
// bounded and a flood of new keys cannot stop new keys from being counted.
func NewBounded(rate float64, burst, maxKeys int) *Limiter {
	l := newWithClock(rate, burst, time.Now)
	l.maxKeys = maxKeys
	return l
}

func newWithClock(rate float64, burst int, now func() time.Time) *Limiter {
	if burst < 1 {
		burst = 1
	}
	return &Limiter{rate: rate, burst: float64(burst), now: now, buckets: make(map[string]*bucket)}
}

// Enabled reports whether the limiter restricts anything.
func (l *Limiter) Enabled() bool { return l != nil && l.rate > 0 }

// Allow takes one token for key. When none is available it returns false and how
// long until one will be.
func (l *Limiter) Allow(key string) (bool, time.Duration) {
	if !l.Enabled() {
		return true, 0
	}
	now := l.now()

	l.mu.Lock()
	defer l.mu.Unlock()

	l.sweep(now)

	b, ok := l.buckets[key]
	if !ok {
		if l.maxKeys > 0 && len(l.buckets) >= l.maxKeys {
			for k := range l.buckets { // map order is unspecified: an arbitrary key
				delete(l.buckets, k)
				break
			}
		}
		b = &bucket{tokens: l.burst, last: now}
		l.buckets[key] = b
	}
	l.refill(b, now)

	if b.tokens >= 1 {
		b.tokens--
		return true, 0
	}
	return false, l.wait(b)
}

// Refund returns one token taken by Allow, up to the burst. It is for callers that
// reserve a token before an outcome is known and keep it only for some outcomes.
// An untracked key (evicted meanwhile) is left untracked.
func (l *Limiter) Refund(key string) {
	if !l.Enabled() {
		return
	}
	now := l.now()

	l.mu.Lock()
	defer l.mu.Unlock()

	b, ok := l.buckets[key]
	if !ok {
		return
	}
	l.refill(b, now)
	b.tokens = math.Min(l.burst, b.tokens+1)
}

func (l *Limiter) sweep(now time.Time) {
	if now.Sub(l.lastSweep) <= idleTTL {
		return
	}
	for k, b := range l.buckets {
		if now.Sub(b.last) > idleTTL {
			delete(l.buckets, k)
		}
	}
	l.lastSweep = now
}

func (l *Limiter) refill(b *bucket, now time.Time) {
	if elapsed := now.Sub(b.last).Seconds(); elapsed > 0 {
		b.tokens = math.Min(l.burst, b.tokens+elapsed*l.rate)
	}
	b.last = now
}

func (l *Limiter) wait(b *bucket) time.Duration {
	return time.Duration((1 - b.tokens) / l.rate * float64(time.Second))
}

// size is the number of tracked keys (tests).
func (l *Limiter) size() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.buckets)
}
