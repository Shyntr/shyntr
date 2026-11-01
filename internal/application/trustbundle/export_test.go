package trustbundle

import "context"

// RefreshForTest enters the refresh path directly, as a caller does that passed
// the freshness check before another caller stored a result.
func (c *Cache) RefreshForTest(ctx context.Context, tenantID, uri string) error {
	return c.refresh(ctx, cacheKey{tenantID: tenantID, uri: uri})
}
