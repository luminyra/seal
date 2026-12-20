package seal

import (
	"context"
	"sync"
	"time"
)

// cache holds values that expire, loading a missing or expired value once
// for all concurrent callers. Callers can cancel their waits independently;
// the load itself runs to completion, bounded by timeout, so a cancelled
// request does not waste the work of the others.
type cache[K comparable, V comparable] struct {
	size    int              // most entries kept; zero or less caches nothing
	timeout time.Duration    // bound on one load
	now     func() time.Time // current time
	keep    func(K) K        // copies a key before it is stored, if not nil
	// load reports the value of a key and how long it stays fresh. A load
	// error, or a freshness of zero or less, is not cached.
	load func(ctx context.Context, key K) (V, time.Duration, error)

	mu        sync.RWMutex
	entries   map[K]cacheEntry[V]
	negatives map[K]cacheEntry[V]
	slots     chan struct{}
	calls     map[K]*cacheCall[V]
}

type cacheEntry[V any] struct {
	value   V
	expires time.Time
}

type cacheCall[V any] struct {
	done  chan struct{}
	value V
	err   error
}

// cacheEvictScan bounds how many entries one insertion into a full cache
// visits looking for expired ones.
const cacheEvictScan = 8

func newCache[K comparable, V comparable](size, concurrency int, timeout time.Duration, now func() time.Time, load func(context.Context, K) (V, time.Duration, error)) *cache[K, V] {
	if concurrency == 0 {
		concurrency = 32
	}
	return &cache[K, V]{
		size: size, timeout: timeout, now: now, load: load,
		entries: make(map[K]cacheEntry[V]), negatives: make(map[K]cacheEntry[V]), slots: make(chan struct{}, concurrency), calls: make(map[K]*cacheCall[V]),
	}
}

// lookup requires at least the read lock.
func (c *cache[K, V]) lookup(key K) (cacheEntry[V], bool) {
	e, ok := c.entries[key]
	if !ok {
		e, ok = c.negatives[key]
	}
	return e, ok
}

// get returns the value of key while it is fresh, and otherwise loads it.
func (c *cache[K, V]) get(ctx context.Context, key K) (V, error) {
	c.mu.RLock()
	entry, ok := c.lookup(key)
	c.mu.RUnlock()
	if ok && c.now().Before(entry.expires) {
		return entry.value, nil
	}
	var zero V
	if ctx.Err() != nil {
		return zero, cancelled(ctx)
	}
	c.mu.Lock()
	call := c.calls[key]
	if call == nil {
		if entry, ok := c.lookup(key); ok && c.now().Before(entry.expires) {
			c.mu.Unlock()
			return entry.value, nil
		}
		c.mu.Unlock()
		select {
		case c.slots <- struct{}{}:
		case <-ctx.Done():
			return zero, cancelled(ctx)
		}
		// Another caller may have filled this key while we waited.
		c.mu.Lock()
		if entry, ok := c.lookup(key); ok && c.now().Before(entry.expires) {
			c.mu.Unlock()
			<-c.slots
			return entry.value, nil
		}
		if call = c.calls[key]; call != nil {
			<-c.slots
		} else {
			if c.keep != nil {
				key = c.keep(key)
			}
			call = &cacheCall[V]{done: make(chan struct{})}
			c.calls[key] = call
			go c.fill(context.WithoutCancel(ctx), key, call)
		}
	}
	c.mu.Unlock()
	select {
	case <-ctx.Done():
		return zero, cancelled(ctx)
	case <-call.done:
		if ctx.Err() != nil {
			return zero, cancelled(ctx)
		}
		return call.value, call.err
	}
}

// cancelled reports that the caller gave up waiting for a value: the
// credentials could not be checked in time, which is not the caller's fault,
// so the error matches ErrKeysUnavailable and the cause of ctx.
func cancelled(ctx context.Context) error {
	return unavailable(context.Cause(ctx))
}

func (c *cache[K, V]) fill(ctx context.Context, key K, call *cacheCall[V]) {
	defer func() { <-c.slots }()
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	value, ttl, err := c.load(ctx, key)
	c.mu.Lock()
	defer c.mu.Unlock()
	if err == nil && ttl > 0 && c.size > 0 {
		c.put(key, value, c.now().Add(ttl))
	}
	call.value, call.err = value, err
	delete(c.calls, key)
	close(call.done)
}

// put stores value under key. A full cache first drops an arbitrary entry
// and any expired ones among the few it visits, so an insertion costs the
// same however large the cache is.
func (c *cache[K, V]) put(key K, value V, expires time.Time) {
	// Credential loaders use a nil pointer for a negative result.
	var zero V
	entries, size := c.entries, c.size
	if value == zero {
		delete(c.entries, key)
		entries, size = c.negatives, max(1, c.size/8)
	} else {
		delete(c.negatives, key)
	}
	if _, found := entries[key]; !found && len(entries) >= size {
		now, visited := c.now(), 0
		for k, e := range entries {
			if visited == 0 || !now.Before(e.expires) {
				delete(entries, k)
			}
			if visited++; visited == cacheEvictScan {
				break
			}
		}
	}
	entries[key] = cacheEntry[V]{value: value, expires: expires}
}
