package ratelimit

import (
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

type clock struct{ t time.Time }

func (c *clock) now() time.Time          { return c.t }
func (c *clock) advance(d time.Duration) { c.t = c.t.Add(d) }

func TestLimiter_BurstThenRate(t *testing.T) {
	c := &clock{t: time.Unix(1_700_000_000, 0)}
	l := newWithClock(2, 3, c.now) // 2/s, burst 3

	for i := 0; i < 3; i++ {
		ok, _ := l.Allow("a")
		assert.True(t, ok, "burst %d", i)
	}
	ok, wait := l.Allow("a")
	assert.False(t, ok, "burst exhausted")
	assert.Equal(t, 500*time.Millisecond, wait, "next token at 1/rate")

	c.advance(500 * time.Millisecond)
	ok, _ = l.Allow("a")
	assert.True(t, ok, "one token refilled")
	ok, _ = l.Allow("a")
	assert.False(t, ok)

	c.advance(time.Hour)
	for i := 0; i < 3; i++ {
		ok, _ := l.Allow("a")
		assert.True(t, ok, "refill is capped at the burst")
	}
	ok, _ = l.Allow("a")
	assert.False(t, ok)
}

func TestLimiter_KeysAreIndependent(t *testing.T) {
	c := &clock{t: time.Unix(1_700_000_000, 0)}
	l := newWithClock(1, 1, c.now)
	ok, _ := l.Allow("tenant-a|client-1")
	assert.True(t, ok)
	ok, _ = l.Allow("tenant-a|client-1")
	assert.False(t, ok)
	ok, _ = l.Allow("tenant-a|client-2")
	assert.True(t, ok, "another client is unaffected")
	ok, _ = l.Allow("tenant-b|client-1")
	assert.True(t, ok, "the same client id in another tenant is another key")
}

func TestLimiter_DisabledAllowsEverything(t *testing.T) {
	l := New(0, 0)
	assert.False(t, l.Enabled())
	for i := 0; i < 1000; i++ {
		ok, _ := l.Allow("a")
		assert.True(t, ok)
	}
	var nilLimiter *Limiter
	ok, _ := nilLimiter.Allow("a")
	assert.True(t, ok, "a nil limiter is disabled")
}

func TestLimiter_EvictsIdleKeys(t *testing.T) {
	c := &clock{t: time.Unix(1_700_000_000, 0)}
	l := newWithClock(1, 1, c.now)
	for _, k := range []string{"a", "b", "c"} {
		l.Allow(k)
	}
	assert.Equal(t, 3, l.size())
	c.advance(idleTTL + time.Second)
	l.Allow("d")
	assert.Equal(t, 1, l.size(), "keys idle past the TTL are forgotten")
}

func TestLimiter_ConcurrentUseNeverExceedsBurst(t *testing.T) {
	c := &clock{t: time.Unix(1_700_000_000, 0)}
	l := newWithClock(1, 10, c.now)
	var wg sync.WaitGroup
	var mu sync.Mutex
	allowed := 0
	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if ok, _ := l.Allow("k"); ok {
				mu.Lock()
				allowed++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	assert.Equal(t, 10, allowed)
}

func TestLimiter_ExhaustedPeeksWithoutTakingATokenOrAddingAKey(t *testing.T) {
	c := &clock{t: time.Unix(1_700_000_000, 0)}
	l := newWithClock(1, 2, c.now)

	exhausted, _ := l.Exhausted("unseen")
	assert.False(t, exhausted)
	assert.Equal(t, 0, l.size(), "a peek must not track a key")

	l.Allow("a")
	exhausted, _ = l.Exhausted("a")
	assert.False(t, exhausted, "one token left")
	exhausted, _ = l.Exhausted("a")
	assert.False(t, exhausted, "peeking does not spend it")

	l.Allow("a")
	exhausted, wait := l.Exhausted("a")
	assert.True(t, exhausted)
	assert.Equal(t, time.Second, wait)

	c.advance(time.Second)
	exhausted, _ = l.Exhausted("a")
	assert.False(t, exhausted, "refilled")

	var disabled *Limiter
	exhausted, _ = disabled.Exhausted("a")
	assert.False(t, exhausted)
}

func TestLimiter_BoundedKeepsAtMostMaxKeys(t *testing.T) {
	l := NewBounded(1, 1, 3)
	for _, k := range []string{"a", "b", "c", "d", "e"} {
		ok, _ := l.Allow(k)
		assert.True(t, ok, "a new key starts with a full bucket: %s", k)
		assert.LessOrEqual(t, l.size(), 3)
	}
	ok, _ := l.Allow("e")
	assert.False(t, ok, "the newest key is tracked and counted")
}
