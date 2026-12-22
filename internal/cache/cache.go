package cache

import (
	"container/list"
	"context"
	"sync"
	"time"
)

// Cache retains successful lookups for a fixed duration and evicts the least
// recently used entry when full.
type Cache[K comparable, V any] struct {
	mu      sync.Mutex
	entries map[K]*list.Element
	recent  list.List
	loads   map[K]*lookup[V]
	limit   int
	ttl     time.Duration
	admit   func(V) bool
}

type entry[K comparable, V any] struct {
	key     K
	value   V
	expires time.Time
}

type lookup[V any] struct {
	done     chan struct{}
	value    V
	err      error
	canceled bool
}

func New[K comparable, V any](limit int, ttl time.Duration) *Cache[K, V] {
	return &Cache[K, V]{
		entries: make(map[K]*list.Element),
		loads:   make(map[K]*lookup[V]),
		limit:   limit,
		ttl:     ttl,
	}
}

// NewWithAdmission restricts which values the cache retains. An unadmitted
// result is still returned to every caller waiting on the same lookup.
func NewWithAdmission[K comparable, V any](limit int, ttl time.Duration, admit func(V) bool) *Cache[K, V] {
	c := New[K, V](limit, ttl)
	c.admit = admit
	return c
}

func (c *Cache[K, V]) Get(key K) (V, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.get(key, time.Now())
}

func (c *Cache[K, V]) get(key K, now time.Time) (V, bool) {
	if element := c.entries[key]; element != nil {
		item := element.Value.(entry[K, V])
		if now.Before(item.expires) {
			c.recent.MoveToFront(element)
			return item.value, true
		}
		c.remove(element)
	}
	var zero V
	return zero, false
}

func (c *Cache[K, V]) Put(key K, value V) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.put(key, value)
}

func (c *Cache[K, V]) put(key K, value V) {
	if c.admit != nil && !c.admit(value) {
		if element := c.entries[key]; element != nil {
			c.remove(element)
		}
		return
	}
	item := entry[K, V]{key: key, value: value, expires: time.Now().Add(c.ttl)}
	if element := c.entries[key]; element != nil {
		element.Value = item
		c.recent.MoveToFront(element)
		return
	}
	c.entries[key] = c.recent.PushFront(item)
	if len(c.entries) > c.limit {
		c.remove(c.recent.Back())
	}
}

func (c *Cache[K, V]) remove(element *list.Element) {
	delete(c.entries, element.Value.(entry[K, V]).key)
	c.recent.Remove(element)
}

// GetOrLoad shares concurrent misses for the same key. Failed lookups are
// returned to the callers but never retained. A waiter can retry if the
// initiating request was canceled.
func (c *Cache[K, V]) GetOrLoad(ctx context.Context, key K, load func() (V, error)) (V, error) {
	for {
		var zero V
		if err := ctx.Err(); err != nil {
			return zero, err
		}
		c.mu.Lock()
		if value, ok := c.get(key, time.Now()); ok {
			c.mu.Unlock()
			return value, nil
		}
		if pending := c.loads[key]; pending != nil {
			c.mu.Unlock()
			select {
			case <-ctx.Done():
				return zero, ctx.Err()
			case <-pending.done:
				if pending.canceled {
					continue
				}
				return pending.value, pending.err
			}
		}
		pending := &lookup[V]{done: make(chan struct{})}
		c.loads[key] = pending
		c.mu.Unlock()

		return c.load(ctx, key, pending, load)
	}
}

func (c *Cache[K, V]) load(ctx context.Context, key K, pending *lookup[V], load func() (V, error)) (value V, err error) {
	// Always wake waiters, including when the initiating handler panics.
	completed := false
	defer func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		if completed && err == nil {
			c.put(key, value)
		}
		pending.value, pending.err = value, err
		pending.canceled = !completed || (err != nil && ctx.Err() != nil)
		delete(c.loads, key)
		close(pending.done)
	}()
	value, err = load()
	completed = true
	return value, err
}
