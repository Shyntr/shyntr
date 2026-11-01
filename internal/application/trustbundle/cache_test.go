package trustbundle_test

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Shyntr/shyntr/internal/application/trustbundle"
	"github.com/Shyntr/shyntr/internal/testsupport/pki"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// bundleJSON builds a SPIFFE bundle document. Each x5c entry is one key's chain.
func bundleJSON(t *testing.T, refreshHint int64, keys ...map[string]any) []byte {
	t.Helper()
	doc := map[string]any{"keys": keys, "spiffe_sequence": 1}
	if refreshHint >= 0 {
		doc["spiffe_refresh_hint"] = refreshHint
	}
	raw, err := json.Marshal(doc)
	require.NoError(t, err)
	return raw
}

func x509Key(certs ...*x509.Certificate) map[string]any {
	x5c := make([]string, 0, len(certs))
	for _, c := range certs {
		x5c = append(x5c, base64.StdEncoding.EncodeToString(c.Raw))
	}
	return map[string]any{"kty": "EC", "use": "x509-svid", "x5c": x5c}
}

func jwtKey() map[string]any {
	return map[string]any{"kty": "EC", "use": "jwt-svid", "kid": "k1", "crv": "P-256", "x": "AA", "y": "AA"}
}

func TestParseBundle(t *testing.T) {
	a := pki.NewCA(t, "authority A")
	b := pki.NewCA(t, "authority B")
	leaf := a.IssueClient(t, pki.LeafOptions{URIs: []string{"spiffe://td/agent"}})

	t.Run("x509 authorities, refresh hint and sequence", func(t *testing.T) {
		bundle, err := trustbundle.ParseBundle(bundleJSON(t, 300, x509Key(a.Cert), x509Key(b.Cert)))
		require.NoError(t, err)
		require.Len(t, bundle.Authorities, 2)
		assert.True(t, bundle.Authorities[0].Equal(a.Cert))
		assert.Equal(t, 5*time.Minute, bundle.RefreshHint)
		assert.Equal(t, uint64(1), bundle.Sequence)
	})
	t.Run("jwt-svid keys are ignored", func(t *testing.T) {
		bundle, err := trustbundle.ParseBundle(bundleJSON(t, -1, jwtKey(), x509Key(a.Cert)))
		require.NoError(t, err)
		require.Len(t, bundle.Authorities, 1)
		assert.Zero(t, bundle.RefreshHint, "no hint in the bundle")
	})

	refused := map[string][]byte{
		"x5c with two certificates":   bundleJSON(t, 60, x509Key(a.Cert, b.Cert)),
		"x5c with no certificate":     bundleJSON(t, 60, x509Key()),
		"only jwt-svid keys":          bundleJSON(t, 60, jwtKey()),
		"no keys":                     bundleJSON(t, 60),
		"a leaf as authority":         bundleJSON(t, 60, x509Key(leaf.Cert)),
		"x5c that is not base64":      bundleJSON(t, 60, map[string]any{"use": "x509-svid", "x5c": []string{"%%%"}}),
		"x5c that is not DER":         bundleJSON(t, 60, map[string]any{"use": "x509-svid", "x5c": []string{"AAAA"}}),
		"not JSON":                    []byte("<html>"),
		"one bad key among good keys": bundleJSON(t, 60, x509Key(a.Cert), x509Key(a.Cert, b.Cert)),
	}
	refused["negative refresh hint"] = []byte(`{"keys":[` + string(mustJSON(t, x509Key(a.Cert))) + `],"spiffe_refresh_hint":-5}`)
	for name, raw := range refused {
		t.Run("refused: "+name, func(t *testing.T) {
			_, err := trustbundle.ParseBundle(raw)
			require.Error(t, err)
		})
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	require.NoError(t, err)
	return raw
}

// fakeFetcher serves a configurable document and counts fetches.
type fakeFetcher struct {
	mu    sync.Mutex
	body  []byte
	err   error
	calls atomic.Int64
	// gate, when set, blocks each fetch until it is closed.
	gate chan struct{}
}

func (f *fakeFetcher) set(body []byte, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.body, f.err = body, err
}

func (f *fakeFetcher) Fetch(ctx context.Context, _, _ string) ([]byte, error) {
	f.calls.Add(1)
	if f.gate != nil {
		select {
		case <-f.gate:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.body, f.err
}

// clock is a manual clock.
type clock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *clock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

const uri = "https://bundle.example.org/td.json"

func newCache(f trustbundle.Fetcher, clk *clock) *trustbundle.Cache {
	return trustbundle.NewCache(f, trustbundle.Options{
		MinRefresh: time.Minute, MaxRefresh: time.Hour, MaxStaleness: 24 * time.Hour, Now: clk.Now,
	})
}

func TestCache_RefreshInterval(t *testing.T) {
	c := trustbundle.NewCache(&fakeFetcher{}, trustbundle.Options{MinRefresh: time.Minute, MaxRefresh: time.Hour})
	assert.Equal(t, time.Minute, c.RefreshInterval(time.Second), "below the minimum")
	assert.Equal(t, 10*time.Minute, c.RefreshInterval(10*time.Minute), "within the bounds")
	assert.Equal(t, time.Hour, c.RefreshInterval(48*time.Hour), "above the maximum")
	assert.Equal(t, trustbundle.DefaultRefreshHint, c.RefreshInterval(0), "no hint")
}

func TestCache_RefreshesAfterTheClampedHint(t *testing.T) {
	a := pki.NewCA(t, "authority A")
	b := pki.NewCA(t, "authority B")
	clk := &clock{now: time.Unix(1_800_000_000, 0)}
	f := &fakeFetcher{}
	f.set(bundleJSON(t, 1, x509Key(a.Cert)), nil) // 1s hint, clamped to 1m
	c := newCache(f, clk)

	got, err := c.Authorities(context.Background(), "tenant-a", uri)
	require.NoError(t, err)
	assert.True(t, got[0].Equal(a.Cert))

	f.set(bundleJSON(t, 1, x509Key(b.Cert)), nil)
	clk.Advance(59 * time.Second)
	got, err = c.Authorities(context.Background(), "tenant-a", uri)
	require.NoError(t, err)
	assert.True(t, got[0].Equal(a.Cert), "cached until the clamped interval")
	assert.Equal(t, int64(1), f.calls.Load())

	clk.Advance(2 * time.Second)
	got, err = c.Authorities(context.Background(), "tenant-a", uri)
	require.NoError(t, err)
	assert.True(t, got[0].Equal(b.Cert), "rotated after the interval")
	assert.Equal(t, int64(2), f.calls.Load())
}

func TestCache_NeverServesABundleThatWasNeverFetched(t *testing.T) {
	clk := &clock{now: time.Unix(1_800_000_000, 0)}
	f := &fakeFetcher{}
	f.set(nil, errors.New("connection refused"))
	c := newCache(f, clk)

	_, err := c.Authorities(context.Background(), "tenant-a", uri)
	require.ErrorIs(t, err, trustbundle.ErrUnavailable)

	// The failure is remembered for MinRefresh: a burst does not hit the endpoint.
	_, err = c.Authorities(context.Background(), "tenant-a", uri)
	require.ErrorIs(t, err, trustbundle.ErrUnavailable)
	assert.Equal(t, int64(1), f.calls.Load())

	t.Run("an invalid document is not a bundle either", func(t *testing.T) {
		g := &fakeFetcher{}
		g.set(bundleJSON(t, 60, jwtKey()), nil)
		_, err := newCache(g, clk).Authorities(context.Background(), "tenant-a", uri)
		require.ErrorIs(t, err, trustbundle.ErrUnavailable)
	})
}

func TestCache_StaleBundleWithinTheLimitThenFailsClosed(t *testing.T) {
	a := pki.NewCA(t, "authority A")
	clk := &clock{now: time.Unix(1_800_000_000, 0)}
	f := &fakeFetcher{}
	f.set(bundleJSON(t, 3600, x509Key(a.Cert)), nil)
	c := newCache(f, clk)
	_, err := c.Authorities(context.Background(), "tenant-a", uri)
	require.NoError(t, err)

	f.set(nil, errors.New("endpoint down"))
	var reported []bool
	c = trustbundle.NewCache(f, trustbundle.Options{
		MinRefresh: time.Minute, MaxRefresh: time.Hour, MaxStaleness: 24 * time.Hour, Now: clk.Now,
		OnRefreshError: func(tenantID, u string, err error, haveLastGood bool) {
			assert.Equal(t, "tenant-a", tenantID)
			assert.Equal(t, uri, u)
			assert.Error(t, err)
			reported = append(reported, haveLastGood)
		},
	})
	_, err = c.Authorities(context.Background(), "tenant-a", uri)
	require.ErrorIs(t, err, trustbundle.ErrUnavailable)
	assert.Equal(t, []bool{false}, reported, "a failure without a last good bundle is reported")
	f.set(bundleJSON(t, 3600, x509Key(a.Cert)), nil)
	clk.Advance(time.Minute)
	_, err = c.Authorities(context.Background(), "tenant-a", uri)
	require.NoError(t, err)
	f.set(nil, errors.New("endpoint down"))
	calls := f.calls.Load()

	clk.Advance(2 * time.Hour)
	got, err := c.Authorities(context.Background(), "tenant-a", uri)
	require.NoError(t, err, "the last good bundle is used while within the staleness limit")
	assert.True(t, got[0].Equal(a.Cert))

	assert.Equal(t, []bool{false, true}, reported, "a failure with a last good bundle is reported as such")

	clk.Advance(30 * time.Second)
	_, err = c.Authorities(context.Background(), "tenant-a", uri)
	require.NoError(t, err)
	assert.Equal(t, calls+1, f.calls.Load(), "retries wait MinRefresh after a failure")

	clk.Advance(22*time.Hour + time.Minute)
	_, err = c.Authorities(context.Background(), "tenant-a", uri)
	require.ErrorIs(t, err, trustbundle.ErrStale, "beyond the limit the cache fails closed")

	// A bad document is a failed refresh as well: it does not replace the bundle.
	f.set(bundleJSON(t, 60, x509Key(a.Cert, a.Cert)), nil)
	clk.Advance(2 * time.Minute)
	_, err = c.Authorities(context.Background(), "tenant-a", uri)
	require.ErrorIs(t, err, trustbundle.ErrStale)

	// Recovery: the next good fetch is served again.
	f.set(bundleJSON(t, 3600, x509Key(a.Cert)), nil)
	clk.Advance(2 * time.Minute)
	_, err = c.Authorities(context.Background(), "tenant-a", uri)
	require.NoError(t, err)
}

func TestCache_SingleFlightPerURI(t *testing.T) {
	a := pki.NewCA(t, "authority A")
	clk := &clock{now: time.Unix(1_800_000_000, 0)}
	f := &fakeFetcher{gate: make(chan struct{})}
	f.set(bundleJSON(t, 300, x509Key(a.Cert)), nil)
	c := newCache(f, clk)

	const callers = 64
	var wg sync.WaitGroup
	errs := make(chan error, callers)
	for i := 0; i < callers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got, err := c.Authorities(context.Background(), "tenant-a", uri)
			if err == nil && !got[0].Equal(a.Cert) {
				err = errors.New("wrong authority")
			}
			errs <- err
		}()
	}
	require.Eventually(t, func() bool { return f.calls.Load() >= 1 }, time.Second, time.Millisecond)
	time.Sleep(20 * time.Millisecond) // let the other callers queue behind the fetch
	close(f.gate)
	wg.Wait()
	close(errs)
	for err := range errs {
		require.NoError(t, err)
	}
	assert.Equal(t, int64(1), f.calls.Load(), "one fetch for all concurrent callers")
}

func TestCache_TenantIsPartOfTheKey(t *testing.T) {
	a := pki.NewCA(t, "authority A")
	clk := &clock{now: time.Unix(1_800_000_000, 0)}
	f := &fakeFetcher{}
	f.set(bundleJSON(t, 300, x509Key(a.Cert)), nil)
	c := newCache(f, clk)
	_, err := c.Authorities(context.Background(), "tenant-a", uri)
	require.NoError(t, err)
	_, err = c.Authorities(context.Background(), "tenant-b", uri)
	require.NoError(t, err)
	assert.Equal(t, int64(2), f.calls.Load(), "each tenant fetches under its own outbound policy")
}

func TestCache_Bound(t *testing.T) {
	a := pki.NewCA(t, "authority A")
	clk := &clock{now: time.Unix(1_800_000_000, 0)}
	f := &fakeFetcher{}
	f.set(bundleJSON(t, 300, x509Key(a.Cert)), nil)
	c := trustbundle.NewCache(f, trustbundle.Options{MaxEntries: 3, Now: clk.Now})

	for _, u := range []string{"https://a/1", "https://a/2", "https://a/3"} {
		clk.Advance(time.Second)
		_, err := c.Authorities(context.Background(), "t", u)
		require.NoError(t, err)
	}
	clk.Advance(time.Second)
	_, err := c.Authorities(context.Background(), "t", "https://a/1") // refresh recency of /1
	require.NoError(t, err)
	clk.Advance(time.Second)
	_, err = c.Authorities(context.Background(), "t", "https://a/4")
	require.NoError(t, err)
	assert.Equal(t, 3, c.Len(), "bounded")

	calls := f.calls.Load()
	_, err = c.Authorities(context.Background(), "t", "https://a/1")
	require.NoError(t, err)
	assert.Equal(t, calls, f.calls.Load(), "the recently used entry was kept")
	_, err = c.Authorities(context.Background(), "t", "https://a/2")
	require.NoError(t, err)
	assert.Equal(t, calls+1, f.calls.Load(), "the least recently used entry was evicted")
}

func TestCache_CancelledCallerDoesNotPoisonTheCache(t *testing.T) {
	a := pki.NewCA(t, "authority A")
	clk := &clock{now: time.Unix(1_800_000_000, 0)}
	f := &fakeFetcher{gate: make(chan struct{})}
	f.set(bundleJSON(t, 300, x509Key(a.Cert)), nil)
	c := newCache(f, clk)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := c.Authorities(ctx, "tenant-a", uri)
	require.ErrorIs(t, err, context.Canceled)

	close(f.gate)
	_, err = c.Authorities(context.Background(), "tenant-a", uri)
	require.NoError(t, err, "the next caller fetches again instead of reading a recorded failure")
}

// A caller that passed the freshness check before another caller stored a result
// must not fetch again once it owns the refresh: the stored deadline (refresh
// interval or failure backoff) still applies (Codex review on #78).
func TestCache_RefreshRechecksTheDeadlineAfterTakingOwnership(t *testing.T) {
	a := pki.NewCA(t, "authority A")
	clk := &clock{now: time.Unix(1_800_000_000, 0)}

	t.Run("failure backoff", func(t *testing.T) {
		f := &fakeFetcher{}
		f.set(nil, errors.New("connection refused"))
		c := newCache(f, clk)
		_, err := c.Authorities(context.Background(), "tenant-a", uri)
		require.ErrorIs(t, err, trustbundle.ErrUnavailable)
		require.NoError(t, c.RefreshForTest(context.Background(), "tenant-a", uri))
		assert.Equal(t, int64(1), f.calls.Load(), "the recorded failure is shared, not fetched again")
	})
	t.Run("fresh bundle", func(t *testing.T) {
		f := &fakeFetcher{}
		f.set(bundleJSON(t, 300, x509Key(a.Cert)), nil)
		c := newCache(f, clk)
		_, err := c.Authorities(context.Background(), "tenant-a", uri)
		require.NoError(t, err)
		require.NoError(t, c.RefreshForTest(context.Background(), "tenant-a", uri))
		assert.Equal(t, int64(1), f.calls.Load(), "a bundle within its refresh interval is not fetched again")
	})
}
