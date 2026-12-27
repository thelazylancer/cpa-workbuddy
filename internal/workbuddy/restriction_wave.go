package workbuddy

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	restrictionSigTTL        = 2 * time.Minute
	restrictionSigLimit      = 256
	restrictionWaveWindow    = 15 * time.Minute
	restrictionWaveMinHits   = 2
	restrictionWaveBasePause = 2 * time.Minute
	restrictionWaveMaxPause  = 10 * time.Minute
	restrictionWaveCalmReset = 30 * time.Minute
	restrictionScanTextLimit = 4096
)

type restrictionWaveEntry struct {
	hits      map[string]time.Time // authID -> last 11140 timestamp
	openUntil time.Time
	strikes   int
	lastWave  time.Time
}

type restrictionWaveState struct {
	mu      sync.Mutex
	sigs    map[string]time.Time
	sigOrd  []string
	sigNext int
	sites   map[string]*restrictionWaveEntry
}

func newRestrictionWaveState() *restrictionWaveState {
	return &restrictionWaveState{
		sigs:   make(map[string]time.Time),
		sigOrd: make([]string, 0, restrictionSigLimit),
		sites:  make(map[string]*restrictionWaveEntry),
	}
}

func (r *restrictionWaveState) clear() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.sigs = make(map[string]time.Time)
	r.sigOrd = r.sigOrd[:0]
	r.sigNext = 0
	r.sites = make(map[string]*restrictionWaveEntry)
}

func requestRestrictionKey(siteID, model string, payload []byte) string {
	trimmed := bytes.TrimSpace(payload)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return ""
	}
	var body map[string]json.RawMessage
	if json.Unmarshal(trimmed, &body) != nil || body == nil {
		return ""
	}
	var sysParts []string
	if rawSys := body["system"]; len(bytes.TrimSpace(rawSys)) > 0 {
		sysParts = append(sysParts, boundedRestrictionText(compatibilityContentText(rawSys)))
	}
	var lastUser string
	var msgs []map[string]json.RawMessage
	if rawMsgs := body["messages"]; len(rawMsgs) > 0 && json.Unmarshal(rawMsgs, &msgs) == nil {
		for _, m := range msgs {
			role := compatibilityString(m["role"])
			if role == "system" || role == "developer" {
				if t := boundedRestrictionText(compatibilityContentText(m["content"])); t != "" {
					sysParts = append(sysParts, t)
				}
			} else if role == "user" {
				if t := boundedRestrictionText(compatibilityContentText(m["content"])); t != "" {
					lastUser = t
				}
			}
		}
	}
	if len(sysParts) == 0 && lastUser == "" {
		return ""
	}
	h := sha256.New()
	_, _ = h.Write([]byte(siteID))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(canonicalModelID(model)))
	_, _ = h.Write([]byte{0})
	for _, p := range sysParts {
		_, _ = h.Write([]byte(p))
		_, _ = h.Write([]byte{0})
	}
	_, _ = h.Write([]byte(lastUser))
	return hex.EncodeToString(h.Sum(nil))
}

func boundedRestrictionText(text string) string {
	text = strings.TrimSpace(text)
	if len(text) > restrictionScanTextLimit {
		text = text[:restrictionScanTextLimit]
	}
	return text
}

func (s *Service) checkRestrictionGuards(siteID, reqSig string) *Error {
	if s == nil || s.restrictionWave == nil {
		return nil
	}
	now := time.Now()
	r := s.restrictionWave
	r.mu.Lock()
	defer r.mu.Unlock()

	if entry := r.sites[siteID]; entry != nil && entry.openUntil.After(now) {
		rem := entry.openUntil.Sub(now)
		secs := max(int64(1), int64((rem+time.Second-1)/time.Second))
		return &Error{
			Code:             "restriction_wave_paused",
			Message:          fmt.Sprintf("WorkBuddy %s paused temporarily after multiple 11140 restrictions; retry after %ds", siteID, secs),
			HTTPStatus:       http.StatusServiceUnavailable,
			UpstreamCode:     "11140",
			RetryAfter:       strconv.FormatInt(secs, 10),
			CredentialScoped: false,
		}
	}
	if reqSig != "" {
		if until, ok := r.sigs[reqSig]; ok {
			if until.After(now) {
				return &Error{
					Code:             "account_restricted",
					Message:          "WorkBuddy flagged this request pattern on another account; blocking retry to prevent chain restriction (upstream code 11140)",
					HTTPStatus:       http.StatusForbidden,
					UpstreamCode:     "11140",
					CredentialScoped: false,
				}
			}
			delete(r.sigs, reqSig)
		}
	}
	return nil
}

func (s *Service) noteAccountRestricted(siteID, authID, reqSig string, call func(string, []byte) ([]byte, error), callbackID string) {
	if s == nil || s.restrictionWave == nil {
		return
	}
	now := time.Now()
	r := s.restrictionWave
	r.mu.Lock()
	if reqSig != "" {
		if _, exists := r.sigs[reqSig]; !exists {
			if len(r.sigOrd) == restrictionSigLimit {
				delete(r.sigs, r.sigOrd[r.sigNext])
				r.sigOrd[r.sigNext] = reqSig
				r.sigNext = (r.sigNext + 1) % restrictionSigLimit
			} else {
				r.sigOrd = append(r.sigOrd, reqSig)
			}
		}
		r.sigs[reqSig] = now.Add(restrictionSigTTL)
	}
	pause, opened, distinct := r.recordSiteHitLocked(siteID, authID, now)
	r.mu.Unlock()
	if opened {
		emitHostLog(call, callbackID, "warn", "WorkBuddy 11140 wave breaker opened", map[string]any{
			"site":             siteID,
			"distinct_clients": distinct,
			"paused_for":       pause.String(),
		})
	}
}

func (s *Service) noteSiteRestriction(siteID, authID string, call func(string, []byte) ([]byte, error), callbackID string) {
	s.noteAccountRestricted(siteID, authID, "", call, callbackID)
}

func (r *restrictionWaveState) recordSiteHitLocked(siteID, authID string, now time.Time) (pause time.Duration, opened bool, distinct int) {
	siteID = strings.TrimSpace(siteID)
	authID = strings.TrimSpace(authID)
	if siteID == "" || authID == "" {
		return 0, false, 0
	}
	entry := r.sites[siteID]
	if entry == nil {
		entry = &restrictionWaveEntry{hits: make(map[string]time.Time)}
		r.sites[siteID] = entry
	}
	if !entry.lastWave.IsZero() && now.Sub(entry.lastWave) > restrictionWaveCalmReset {
		entry.strikes = 0
	}
	cutoff := now.Add(-restrictionWaveWindow)
	for id, ts := range entry.hits {
		if ts.Before(cutoff) {
			delete(entry.hits, id)
		}
	}
	entry.hits[authID] = now
	distinct = len(entry.hits)
	if distinct >= restrictionWaveMinHits {
		switch entry.strikes {
		case 0:
			pause = restrictionWaveBasePause
		case 1:
			pause = 5 * time.Minute
		default:
			pause = restrictionWaveMaxPause
		}
		entry.strikes++
		entry.lastWave = now
		if candidate := now.Add(pause); candidate.After(entry.openUntil) {
			entry.openUntil = candidate
		}
		// Require a fresh wave after pausing rather than keeping stale hits around.
		clear(entry.hits)
		return pause, true, distinct
	}
	return 0, false, distinct
}

func siteFromCredentialRaw(raw []byte) string {
	stored, _, handled, err := credentialFromJSON(raw)
	if err != nil || !handled {
		return ""
	}
	if chosen, ok := selectSite(stored.Site); ok {
		return chosen.id
	}
	return ""
}

func (s *Service) restrictionKeyForRequest(req executorRequest) (string, string) {
	siteID := siteFromCredentialRaw(req.StorageJSON)
	if siteID == "" {
		if strings.HasPrefix(req.Model, "wb-ai/") {
			siteID = "workbuddy-ai"
		} else {
			siteID = "workbuddy"
		}
	}
	model := req.Model
	if chosen, ok := selectSite(siteID); ok {
		model = strings.TrimPrefix(model, chosen.modelPrefix)
	}
	return siteID, requestRestrictionKey(siteID, model, req.Payload)
}
