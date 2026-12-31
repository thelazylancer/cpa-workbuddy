package workbuddy

import (
	"fmt"
	"net/http"
	"strconv"
	"sync"
	"time"
)

const (
	sessionDeadWindow  = 60 * time.Second
	sessionDeadMinHits = 2
	sessionDeadPause   = 2 * time.Minute
)

type sessionDeadSiteState struct {
	hits      map[string]time.Time
	openedAt  time.Time
	openUntil time.Time
}

type sessionDeadGate struct {
	mu    sync.Mutex
	sites map[string]*sessionDeadSiteState
}

func newSessionDeadGate() *sessionDeadGate {
	return &sessionDeadGate{sites: make(map[string]*sessionDeadSiteState)}
}

func (g *sessionDeadGate) clear() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.sites = make(map[string]*sessionDeadSiteState)
}

func (g *sessionDeadGate) check(siteID string, now time.Time) *Error {
	if g == nil || siteID == "" {
		return nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	entry := g.sites[siteID]
	if entry == nil || !entry.openUntil.After(now) {
		return nil
	}
	rem := entry.openUntil.Sub(now)
	secs := max(int64(1), int64((rem+time.Second-1)/time.Second))
	return &Error{
		Code:         "session_dead_circuit_open",
		Message:      fmt.Sprintf("WorkBuddy %s paused temporarily after multiple 12153 session failures; retry after %ds", siteID, secs),
		HTTPStatus:   http.StatusServiceUnavailable,
		UpstreamCode: "12153",
		RetryAfter:   strconv.FormatInt(secs, 10),
	}
}

func (g *sessionDeadGate) recordHit(siteID, authID string, now time.Time) (opened bool, pause time.Duration) {
	if g == nil || siteID == "" || authID == "" {
		return false, 0
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	entry := g.sites[siteID]
	if entry == nil {
		entry = &sessionDeadSiteState{hits: make(map[string]time.Time)}
		g.sites[siteID] = entry
	}
	cutoff := now.Add(-sessionDeadWindow)
	for id, ts := range entry.hits {
		if ts.Before(cutoff) {
			delete(entry.hits, id)
		}
	}
	entry.hits[authID] = now
	if len(entry.hits) >= sessionDeadMinHits && !entry.openUntil.After(now) {
		entry.openedAt = now
		entry.openUntil = now.Add(sessionDeadPause)
		return true, sessionDeadPause
	}
	return false, 0
}

func (g *sessionDeadGate) recordSuccess(siteID string) {
	g.recordSuccessAt(siteID, time.Time{})
}

// recordSuccessAt clears an open breaker only if the succeeding request started
// at or after the breaker opened, preventing stale in-flight completions from
// clearing a newer 12153 hold.
func (g *sessionDeadGate) recordSuccessAt(siteID string, startedAt time.Time) {
	if g == nil || siteID == "" {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	entry := g.sites[siteID]
	if entry == nil {
		return
	}
	if !entry.openedAt.IsZero() && !startedAt.IsZero() && startedAt.Before(entry.openedAt) {
		return
	}
	delete(g.sites, siteID)
}
