package api

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"
)

type healthCacheEntry struct {
	val       any
	err       error
	expiresAt time.Time
	staleAt   time.Time
}

type rawJSONCacheEntry struct {
	raw       json.RawMessage
	stamp     string
	expiresAt time.Time
}

type inspectCacheEntry struct {
	val       any
	stamp     int64
	expiresAt time.Time
}

// frameworkPerfCache holds bounded, zero-value-safe TTL + singleflight caches
// for framework health checks, workspace inspections, and serialized JSON
// detail payloads.
type frameworkPerfCache struct {
	healthMu    sync.Mutex
	health      map[string]healthCacheEntry
	healthGroup singleflight.Group

	jsonMu    sync.Mutex
	jsonData  map[string]rawJSONCacheEntry
	jsonGroup singleflight.Group

	inspectMu    sync.Mutex
	inspectData  map[string]inspectCacheEntry
	inspectGroup singleflight.Group
}

const (
	fwHealthOKTTL    = 30 * time.Second
	fwHealthErrTTL   = 10 * time.Second
	fwHealthStaleMax = 3 * time.Minute
	fwJSONMaxEntries = 96
	fwInspectMax     = 64
)

func (c *frameworkPerfCache) healthCheck(
	ctx context.Context,
	key string,
	timeout time.Duration,
	fn func(context.Context) (any, error),
) (any, error) {
	now := time.Now()
	c.healthMu.Lock()
	entry, ok := c.health[key]
	c.healthMu.Unlock()
	if ok && now.Before(entry.expiresAt) {
		return entry.val, entry.err
	}
	if ok && now.Before(entry.staleAt) {
		// Serve stale immediately and refresh asynchronously in background.
		go func() {
			_, _, _ = c.healthGroup.Do(key, func() (any, error) {
				rctx, cancel := context.WithTimeout(context.Background(), timeout)
				defer cancel()
				val, err := fn(rctx)
				c.storeHealth(key, val, err)
				return val, err
			})
		}()
		return entry.val, entry.err
	}
	type pair struct {
		val any
		err error
	}
	res, _, _ := c.healthGroup.Do(key, func() (any, error) {
		rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), timeout)
		defer cancel()
		val, err := fn(rctx)
		c.storeHealth(key, val, err)
		return pair{val: val, err: err}, nil
	})
	p := res.(pair)
	return p.val, p.err
}

func (c *frameworkPerfCache) storeHealth(key string, val any, err error) {
	ttl := fwHealthOKTTL
	if err != nil {
		ttl = fwHealthErrTTL
	}
	now := time.Now()
	c.healthMu.Lock()
	if c.health == nil {
		c.health = map[string]healthCacheEntry{}
	}
	c.health[key] = healthCacheEntry{
		val:       val,
		err:       err,
		expiresAt: now.Add(ttl),
		staleAt:   now.Add(fwHealthStaleMax),
	}
	c.healthMu.Unlock()
}

func (c *frameworkPerfCache) getOrBuildJSON(
	ctx context.Context,
	key, stamp string,
	ttl time.Duration,
	build func(context.Context) (json.RawMessage, bool, error),
) (json.RawMessage, error) {
	now := time.Now()
	c.jsonMu.Lock()
	if entry, ok := c.jsonData[key]; ok && now.Before(entry.expiresAt) && entry.stamp == stamp {
		raw := entry.raw
		c.jsonMu.Unlock()
		return raw, nil
	}
	c.jsonMu.Unlock()

	baseCtx := context.WithoutCancel(ctx)
	val, err, _ := c.jsonGroup.Do(key+"\x00"+stamp, func() (any, error) {
		now := time.Now()
		c.jsonMu.Lock()
		if entry, ok := c.jsonData[key]; ok && now.Before(entry.expiresAt) && entry.stamp == stamp {
			raw := entry.raw
			c.jsonMu.Unlock()
			return raw, nil
		}
		c.jsonMu.Unlock()

		raw, cacheable, err := build(baseCtx)
		if err != nil {
			return nil, err
		}
		if cacheable && len(raw) > 0 && ttl > 0 {
			c.jsonMu.Lock()
			if c.jsonData == nil {
				c.jsonData = map[string]rawJSONCacheEntry{}
			}
			if _, exists := c.jsonData[key]; !exists && len(c.jsonData) >= fwJSONMaxEntries {
				for k, v := range c.jsonData {
					if !now.Before(v.expiresAt) {
						delete(c.jsonData, k)
					}
				}
				for k := range c.jsonData {
					if len(c.jsonData) < fwJSONMaxEntries {
						break
					}
					delete(c.jsonData, k)
				}
			}
			c.jsonData[key] = rawJSONCacheEntry{
				raw:       raw,
				stamp:     stamp,
				expiresAt: time.Now().Add(ttl),
			}
			c.jsonMu.Unlock()
		}
		return raw, nil
	})
	if err != nil {
		return nil, err
	}
	return val.(json.RawMessage), nil
}

func workspaceStamp(dir string) int64 {
	if strings.TrimSpace(dir) == "" {
		return 0
	}
	var latest int64
	if info, err := os.Stat(dir); err == nil {
		latest = info.ModTime().UnixNano() ^ info.Size()
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return latest
	}
	for _, e := range entries {
		if info, err := e.Info(); err == nil {
			latest = latest*31 + info.ModTime().UnixNano() ^ info.Size()
			if e.IsDir() {
				if subEntries, err := os.ReadDir(filepath.Join(dir, e.Name())); err == nil {
					for _, se := range subEntries {
						if si, err := se.Info(); err == nil {
							latest = latest*31 + si.ModTime().UnixNano() ^ si.Size()
						}
					}
				}
			}
		}
	}
	return latest
}

func (c *frameworkPerfCache) getOrInspect(
	key, workspace string,
	ttl time.Duration,
	fn func() (any, error),
) (any, error) {
	stamp := workspaceStamp(workspace)
	now := time.Now()
	c.inspectMu.Lock()
	if entry, ok := c.inspectData[key]; ok && now.Before(entry.expiresAt) && entry.stamp == stamp {
		val := entry.val
		c.inspectMu.Unlock()
		return val, nil
	}
	c.inspectMu.Unlock()

	val, err, _ := c.inspectGroup.Do(key, func() (any, error) {
		out, err := fn()
		if err != nil || out == nil {
			return out, err
		}
		c.inspectMu.Lock()
		if c.inspectData == nil {
			c.inspectData = map[string]inspectCacheEntry{}
		}
		if _, exists := c.inspectData[key]; !exists && len(c.inspectData) >= fwInspectMax {
			for k := range c.inspectData {
				delete(c.inspectData, k)
				if len(c.inspectData) < fwInspectMax {
					break
				}
			}
		}
		c.inspectData[key] = inspectCacheEntry{
			val:       out,
			stamp:     stamp,
			expiresAt: time.Now().Add(ttl),
		}
		c.inspectMu.Unlock()
		return out, nil
	})
	return val, err
}
