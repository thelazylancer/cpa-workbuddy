package workbuddy

import (
	"strings"
	"sync"
	"time"
)

const gateway401Window = 5 * time.Second

// gateway401Gate coalesces bursts of concurrent 401 rejections for the same
// account within a short window so in-flight requests trigger only one refresh
// verification / failure strike instead of tripping thresholds immediately.
type gateway401Gate struct {
	mu   sync.Mutex
	last map[string]time.Time
}

func newGateway401Gate() *gateway401Gate {
	return &gateway401Gate{last: make(map[string]time.Time)}
}

func (g *gateway401Gate) claim(authID string, now time.Time) bool {
	if g == nil {
		return true
	}
	id := strings.TrimSpace(authID)
	if id == "" {
		return true
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.last == nil {
		g.last = make(map[string]time.Time)
	}
	if prev, ok := g.last[id]; ok && now.Sub(prev) < gateway401Window {
		return false
	}
	g.last[id] = now
	// Prune stale entries lazily to keep memory bounded.
	if len(g.last) > 512 {
		cutoff := now.Add(-gateway401Window)
		for k, ts := range g.last {
			if ts.Before(cutoff) {
				delete(g.last, k)
			}
		}
	}
	return true
}

func (g *gateway401Gate) clear() {
	if g == nil {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	clear(g.last)
}
