package auth

import (
	"container/list"
	"sync"
	"time"
)

// tokenCache maps a token digest to a value that expires. Entries are evicted
// least-recently-used once the cache holds max of them, which bounds the memory
// the tables can hold however many tokens are issued. A max of zero or less
// disables the cache.
type tokenCache[T any] struct {
	mu    sync.Mutex
	max   int
	order *list.List
	items map[string]*list.Element
}

type cacheEntry[T any] struct {
	key     string
	value   T
	expires time.Time
}

func newTokenCache[T any](limit int) *tokenCache[T] {
	return &tokenCache[T]{
		max:   limit,
		order: list.New(),
		items: make(map[string]*list.Element),
	}
}

// get returns the value stored for key if it has not expired by now.
func (c *tokenCache[T]) get(key string, now time.Time) (T, bool) {
	var zero T
	if c.max <= 0 {
		return zero, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	el, ok := c.items[key]
	if !ok {
		return zero, false
	}
	entry := el.Value.(*cacheEntry[T])
	if !now.Before(entry.expires) {
		c.remove(el)
		return zero, false
	}
	c.order.MoveToFront(el)
	return entry.value, true
}

// put stores value under key until expires, dropping the least recently used
// entry when the cache is full. An expiry already reached at now is not stored,
// so a caller cannot install an entry that is served once and then expires.
func (c *tokenCache[T]) put(key string, value T, expires, now time.Time) {
	if c.max <= 0 || !now.Before(expires) {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	if el, ok := c.items[key]; ok {
		entry := el.Value.(*cacheEntry[T])
		entry.value, entry.expires = value, expires
		c.order.MoveToFront(el)
		return
	}
	for c.order.Len() >= c.max {
		c.remove(c.order.Back())
	}
	c.items[key] = c.order.PushFront(&cacheEntry[T]{key: key, value: value, expires: expires})
}

// add is put for a table whose live entries must never be evicted. When the
// cache is full it forgets the expired entries, and when that frees nothing it
// refuses value and reports false rather than dropping a live entry.
func (c *tokenCache[T]) add(key string, value T, expires, now time.Time) bool {
	if c.max <= 0 {
		return false
	}
	if !now.Before(expires) {
		return true
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	if el, ok := c.items[key]; ok {
		entry := el.Value.(*cacheEntry[T])
		entry.value, entry.expires = value, expires
		c.order.MoveToFront(el)
		return true
	}
	if c.order.Len() >= c.max {
		for el := c.order.Front(); el != nil; {
			next := el.Next()
			if !now.Before(el.Value.(*cacheEntry[T]).expires) {
				c.remove(el)
			}
			el = next
		}
	}
	if c.order.Len() >= c.max {
		return false
	}
	c.items[key] = c.order.PushFront(&cacheEntry[T]{key: key, value: value, expires: expires})
	return true
}

// take returns and forgets the value stored for key if it has not expired by
// now and consume accepts it. It is the single-use read: two callers racing on
// one key see one hit. consume sees the live value under the lock, and a value
// it declines stays stored and is not returned. An expired entry is forgotten
// without consulting consume.
func (c *tokenCache[T]) take(key string, now time.Time, consume func(T) bool) (T, bool) {
	var zero T
	if c.max <= 0 {
		return zero, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	el, ok := c.items[key]
	if !ok {
		return zero, false
	}
	entry := el.Value.(*cacheEntry[T])
	if !now.Before(entry.expires) {
		c.remove(el)
		return zero, false
	}
	if !consume(entry.value) {
		return zero, false
	}
	c.remove(el)
	return entry.value, true
}

// deleteWhere forgets every entry match accepts and reports how many it
// forgot.
func (c *tokenCache[T]) deleteWhere(match func(T) bool) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	deleted := 0
	for el := c.order.Front(); el != nil; {
		next := el.Next()
		if match(el.Value.(*cacheEntry[T]).value) {
			c.remove(el)
			deleted++
		}
		el = next
	}
	return deleted
}

// each visits every entry live at now, from least to most recently used,
// which is the order a sequence of puts must replay to rebuild the cache as
// it stands.
func (c *tokenCache[T]) each(now time.Time, visit func(key string, value T, expires time.Time)) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for el := c.order.Back(); el != nil; el = el.Prev() {
		entry := el.Value.(*cacheEntry[T])
		if now.Before(entry.expires) {
			visit(entry.key, entry.value, entry.expires)
		}
	}
}

func (c *tokenCache[T]) remove(el *list.Element) {
	if el == nil {
		return
	}
	c.order.Remove(el)
	delete(c.items, el.Value.(*cacheEntry[T]).key)
}

func (c *tokenCache[T]) len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.order.Len()
}
