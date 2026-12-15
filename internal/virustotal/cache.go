package virustotal

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

const (
	// A known file's detection count drifts as engines update, so a found
	// report is re-checked after a day. A file VirusTotal has not seen may be
	// uploaded by someone else at any time, so that answer keeps for less.
	foundTTL    = 24 * time.Hour
	notFoundTTL = 6 * time.Hour
	maxEntries  = 2000
)

// cache is the on-disk record of answers and of today's lookup count, so a
// restart neither repeats lookups nor forgets how much quota is spent.
type cache struct {
	mu   sync.Mutex
	path string

	Day     string             `json:"day"`
	Used    int                `json:"used"`
	Reports map[string]*Report `json:"reports"`
}

func loadCache(path string) *cache {
	c := &cache{path: path, Reports: map[string]*Report{}}
	if path == "" {
		return c
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return c
	}
	var on cache
	if json.Unmarshal(b, &on) == nil {
		c.Day, c.Used = on.Day, on.Used
		if on.Reports != nil {
			c.Reports = on.Reports
		}
	}
	return c
}

func ttl(r *Report) time.Duration {
	if r.Found {
		return foundTTL
	}
	return notFoundTTL
}

func (c *cache) get(sha string, now time.Time) (*Report, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	r, ok := c.Reports[sha]
	if !ok || now.Sub(r.CheckedAt) > ttl(r) {
		return nil, false
	}
	cp := *r
	return &cp, true
}

func (c *cache) put(r *Report) {
	c.mu.Lock()
	defer c.mu.Unlock()
	cp := *r
	c.Reports[r.SHA256] = &cp
	if len(c.Reports) > maxEntries {
		type kv struct {
			k string
			t time.Time
		}
		all := make([]kv, 0, len(c.Reports))
		for k, v := range c.Reports {
			all = append(all, kv{k, v.CheckedAt})
		}
		sort.Slice(all, func(i, j int) bool { return all[i].t.Before(all[j].t) })
		for _, e := range all[:len(all)-maxEntries] {
			delete(c.Reports, e.k)
		}
	}
}

func (c *cache) setUsage(day string, used int) {
	c.mu.Lock()
	c.Day, c.Used = day, used
	c.mu.Unlock()
}

// save writes atomically. Failure is not fatal: the cache only saves quota.
func (c *cache) save() {
	if c.path == "" {
		return
	}
	c.mu.Lock()
	b, err := json.Marshal(c)
	c.mu.Unlock()
	if err != nil {
		return
	}
	if err := os.MkdirAll(filepath.Dir(c.path), 0o755); err != nil {
		return
	}
	tmp := c.path + ".tmp"
	if os.WriteFile(tmp, b, 0o644) == nil {
		os.Rename(tmp, c.path)
	}
}
