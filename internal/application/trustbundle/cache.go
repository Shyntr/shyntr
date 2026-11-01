package trustbundle

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"sync"
	"time"
)

// Fetcher retrieves the raw bundle document behind uri under the outbound policy of
// tenantID. The adapter enforces https, the outbound guard, a timeout and a size
// bound.
type Fetcher interface {
	Fetch(ctx context.Context, tenantID, uri string) ([]byte, error)
}

var (
	// ErrUnavailable means no bundle has ever been fetched successfully for the URI
	// (or the last one was evicted); nothing is served in that case.
	ErrUnavailable = errors.New("the trust bundle is not available")
	// ErrStale means the last good bundle is older than the staleness limit and
	// refreshing it failed: the cache fails closed.
	ErrStale = errors.New("the trust bundle is stale beyond the allowed limit")
)

// Defaults for Options. DefaultRefreshHint applies when a bundle carries no
// spiffe_refresh_hint; it is clamped like any hint.
const (
	DefaultMinRefresh   = time.Minute
	DefaultMaxRefresh   = time.Hour
	DefaultMaxStaleness = 24 * time.Hour
	DefaultMaxEntries   = 1024
	DefaultRefreshHint  = 5 * time.Minute
)

// Options configure a Cache. Zero values take the defaults above.
type Options struct {
	// MinRefresh and MaxRefresh clamp spiffe_refresh_hint. MinRefresh is also the
	// retry interval after a failed fetch.
	MinRefresh time.Duration
	MaxRefresh time.Duration
	// MaxStaleness is how long the last good bundle is used while refreshes fail.
	MaxStaleness time.Duration
	// MaxEntries bounds the number of cached (tenant, URI) pairs; the least recently
	// used pair is evicted beyond it.
	MaxEntries int
	// Now is the clock (time.Now when nil).
	Now func() time.Time
	// OnRefreshError, when set, is told about every failed fetch or parse: the
	// tenant, the bundle URI, the cause, and whether a last good bundle is still
	// held. Client-facing errors carry no cause, so this is where operators see it.
	OnRefreshError func(tenantID, uri string, err error, haveLastGood bool)
}

type cacheKey struct {
	tenantID string
	uri      string
}

type cacheEntry struct {
	bundle    *Bundle   // nil until a fetch has succeeded
	fetchedAt time.Time // time of the last successful fetch
	nextFetch time.Time // no fetch before this time
	lastErr   error     // cause of the last failed fetch, for the returned error
	lastUsed  time.Time
}

type inflightFetch struct {
	done chan struct{}
}

// Cache holds SPIFFE trust bundles keyed by (tenant, bundle URI) and refreshes
// them on demand: a lookup after the refresh interval fetches again, one fetch per
// key at a time. The key includes the tenant because the fetch runs under that
// tenant's outbound policy; a bundle fetched for one tenant is never served to
// another.
type Cache struct {
	fetcher Fetcher
	opts    Options

	mu      sync.Mutex
	entries map[cacheKey]*cacheEntry

	inflightMu sync.Mutex
	inflight   map[cacheKey]*inflightFetch
}

// NewCache returns a Cache that fetches through fetcher.
func NewCache(fetcher Fetcher, opts Options) *Cache {
	if opts.MinRefresh <= 0 {
		opts.MinRefresh = DefaultMinRefresh
	}
	if opts.MaxRefresh <= 0 {
		opts.MaxRefresh = DefaultMaxRefresh
	}
	if opts.MaxRefresh < opts.MinRefresh {
		opts.MaxRefresh = opts.MinRefresh
	}
	if opts.MaxStaleness <= 0 {
		opts.MaxStaleness = DefaultMaxStaleness
	}
	if opts.MaxEntries <= 0 {
		opts.MaxEntries = DefaultMaxEntries
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	return &Cache{
		fetcher:  fetcher,
		opts:     opts,
		entries:  make(map[cacheKey]*cacheEntry),
		inflight: make(map[cacheKey]*inflightFetch),
	}
}

// RefreshInterval clamps a bundle's refresh hint to [MinRefresh, MaxRefresh]; a
// missing hint (zero) takes DefaultRefreshHint first.
func (c *Cache) RefreshInterval(hint time.Duration) time.Duration {
	if hint <= 0 {
		hint = DefaultRefreshHint
	}
	if hint < c.opts.MinRefresh {
		return c.opts.MinRefresh
	}
	if hint > c.opts.MaxRefresh {
		return c.opts.MaxRefresh
	}
	return hint
}

// Authorities returns the X.509 authorities of the bundle behind uri for tenantID.
// It fetches when the refresh interval has passed and serves the last good bundle
// while a refresh fails, up to MaxStaleness; then it fails closed with ErrStale.
// A bundle that was never fetched successfully is never served (ErrUnavailable).
func (c *Cache) Authorities(ctx context.Context, tenantID, uri string) ([]*x509.Certificate, error) {
	key := cacheKey{tenantID: tenantID, uri: uri}
	if snapshot, ok := c.lookup(key); ok && c.opts.Now().Before(snapshot.nextFetch) {
		return c.serve(snapshot)
	}
	if err := c.refresh(ctx, key); err != nil {
		return nil, err
	}
	snapshot, ok := c.lookup(key)
	if !ok {
		return nil, ErrUnavailable
	}
	return c.serve(snapshot)
}

// lookup returns a copy of the entry for key and marks it used.
func (c *Cache) lookup(key cacheKey) (cacheEntry, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	entry, ok := c.entries[key]
	if !ok {
		return cacheEntry{}, false
	}
	entry.lastUsed = c.opts.Now()
	return *entry, true
}

func (c *Cache) serve(entry cacheEntry) ([]*x509.Certificate, error) {
	if entry.bundle == nil {
		if entry.lastErr != nil {
			return nil, fmt.Errorf("%w: %v", ErrUnavailable, entry.lastErr)
		}
		return nil, ErrUnavailable
	}
	if c.opts.Now().Sub(entry.fetchedAt) > c.opts.MaxStaleness {
		if entry.lastErr != nil {
			return nil, fmt.Errorf("%w: %v", ErrStale, entry.lastErr)
		}
		return nil, ErrStale
	}
	return entry.bundle.Authorities, nil
}

// refresh fetches key once at a time: concurrent callers wait for the fetch in
// flight and read its result from the cache. It returns an error only when the
// caller's context ends while waiting or fetching.
func (c *Cache) refresh(ctx context.Context, key cacheKey) error {
	c.inflightMu.Lock()
	if call, ok := c.inflight[key]; ok {
		c.inflightMu.Unlock()
		select {
		case <-call.done:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	call := &inflightFetch{done: make(chan struct{})}
	c.inflight[key] = call
	c.inflightMu.Unlock()

	defer func() {
		c.inflightMu.Lock()
		delete(c.inflight, key)
		close(call.done)
		c.inflightMu.Unlock()
	}()

	// The caller checked freshness before taking ownership; another caller may have
	// stored a result in between. Its deadline (refresh interval or failure
	// backoff) still holds, so the recorded result is shared instead of fetched
	// again.
	if entry, ok := c.lookup(key); ok && c.opts.Now().Before(entry.nextFetch) {
		return nil
	}

	// A caller whose request ended does not decide the cached state: the fetch
	// failure is not recorded, and the next caller fetches again.
	bundle, err := c.fetch(ctx, key)
	if err != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	c.store(key, bundle, err)
	return nil
}

func (c *Cache) fetch(ctx context.Context, key cacheKey) (*Bundle, error) {
	raw, err := c.fetcher.Fetch(ctx, key.tenantID, key.uri)
	if err != nil {
		return nil, err
	}
	return ParseBundle(raw)
}

// store records a fetch result. A success replaces the bundle and schedules the
// next fetch after the clamped refresh hint. A failure keeps any last good bundle
// and schedules a retry after MinRefresh, so a failing endpoint is not fetched on
// every request.
func (c *Cache) store(key cacheKey, bundle *Bundle, fetchErr error) {
	now := c.opts.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	entry, ok := c.entries[key]
	if !ok {
		c.evictLocked()
		entry = &cacheEntry{}
		c.entries[key] = entry
	}
	entry.lastUsed = now
	if fetchErr != nil {
		entry.lastErr = fetchErr
		entry.nextFetch = now.Add(c.opts.MinRefresh)
		if c.opts.OnRefreshError != nil {
			c.opts.OnRefreshError(key.tenantID, key.uri, fetchErr, entry.bundle != nil)
		}
		return
	}
	entry.bundle = bundle
	entry.fetchedAt = now
	entry.lastErr = nil
	entry.nextFetch = now.Add(c.RefreshInterval(bundle.RefreshHint))
}

// evictLocked removes least recently used entries until one more fits.
func (c *Cache) evictLocked() {
	for len(c.entries) >= c.opts.MaxEntries {
		var oldestKey cacheKey
		var oldest time.Time
		first := true
		for k, e := range c.entries {
			if first || e.lastUsed.Before(oldest) {
				oldestKey, oldest, first = k, e.lastUsed, false
			}
		}
		delete(c.entries, oldestKey)
	}
}

// Len reports the number of cached (tenant, URI) pairs.
func (c *Cache) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.entries)
}
