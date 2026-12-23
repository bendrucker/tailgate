package auth

import (
	"container/list"
	"sync"
	"time"
)

// consumedTokens records each rotated refresh token's digest against its
// family, so a second presentation is recognized as reuse rather than as an
// unknown token.
//
// A live entry is never dropped, neither for another family's nor for its own
// family's newer one. Were the oldest dropped to admit the newest, whoever
// held a stolen token could redeem it and then rotate until the entry that
// catches the owner's next presentation was gone.
//
// Two bounds follow from that, and both refuse the new entry rather than evict.
// max bounds the record. perFamily bounds what one family holds of it, so a
// family rotating in a loop stops being recorded long before the record is
// full, and costs only itself the detection of what it rotates past that.
type consumedTokens struct {
	mu        sync.Mutex
	max       int
	perFamily int
	// order runs from the newest entry at the front to the oldest.
	order    *list.List
	items    map[string]*list.Element
	families map[string]map[*list.Element]struct{}
}

type consumedEntry struct {
	digest  string
	family  string
	expires time.Time
}

func newConsumedTokens(limit, perFamily int) *consumedTokens {
	return &consumedTokens{
		max:       limit,
		perFamily: perFamily,
		order:     list.New(),
		items:     make(map[string]*list.Element),
		families:  make(map[string]map[*list.Element]struct{}),
	}
}

// add records digest as consumed under family until expires. It reports false
// when the entry was refused because the family or the record is full of live
// entries. Expired entries are forgotten first to make room.
func (c *consumedTokens) add(digest, family string, expires, now time.Time) bool {
	return c.insert(digest, family, expires, now, true)
}

// restore is add for an entry read back from the state file. Only the record's
// own bound applies: a family that was recorded past its quota, by a build
// that had none, keeps every entry it wrote rather than losing detection of
// some at a restart.
func (c *consumedTokens) restore(digest, family string, expires, now time.Time) bool {
	return c.insert(digest, family, expires, now, false)
}

func (c *consumedTokens) insert(digest, family string, expires, now time.Time, quota bool) bool {
	if c.max <= 0 {
		return false
	}
	if !now.Before(expires) {
		return true
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	if el, ok := c.items[digest]; ok {
		el.Value.(*consumedEntry).expires = expires
		return true
	}
	if quota && len(c.families[family]) >= c.perFamily {
		for el := range c.families[family] {
			if !now.Before(el.Value.(*consumedEntry).expires) {
				c.remove(el)
			}
		}
		if len(c.families[family]) >= c.perFamily {
			return false
		}
	}
	if c.order.Len() >= c.max {
		for el := c.order.Back(); el != nil; {
			newer := el.Prev()
			if !now.Before(el.Value.(*consumedEntry).expires) {
				c.remove(el)
			}
			el = newer
		}
		if c.order.Len() >= c.max {
			return false
		}
	}
	el := c.order.PushFront(&consumedEntry{digest: digest, family: family, expires: expires})
	c.items[digest] = el
	if c.families[family] == nil {
		c.families[family] = make(map[*list.Element]struct{})
	}
	c.families[family][el] = struct{}{}
	return true
}

// family returns the family digest was consumed under, if that entry has not
// expired by now.
func (c *consumedTokens) family(digest string, now time.Time) (string, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	el, ok := c.items[digest]
	if !ok {
		return "", false
	}
	entry := el.Value.(*consumedEntry)
	if !now.Before(entry.expires) {
		c.remove(el)
		return "", false
	}
	return entry.family, true
}

// each visits every entry live at now, oldest first, which is the order a
// sequence of restores must replay to rebuild the record as it stands.
func (c *consumedTokens) each(now time.Time, visit func(digest, family string, expires time.Time)) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for el := c.order.Back(); el != nil; el = el.Prev() {
		entry := el.Value.(*consumedEntry)
		if now.Before(entry.expires) {
			visit(entry.digest, entry.family, entry.expires)
		}
	}
}

func (c *consumedTokens) remove(el *list.Element) {
	entry := c.order.Remove(el).(*consumedEntry)
	delete(c.items, entry.digest)
	delete(c.families[entry.family], el)
	if len(c.families[entry.family]) == 0 {
		delete(c.families, entry.family)
	}
}

func (c *consumedTokens) len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.order.Len()
}
