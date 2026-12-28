package workbuddy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	fallbackPrimaryModel      = "deepseek-v4.1-flash"
	cooldownsPathEnv          = "CPA_WORKBUDDY_COOLDOWNS_PATH"
	channelBreakerThreshold   = 5
	channelBreakerBaseBackoff = 5 * time.Minute
	channelBreakerMaxBackoff  = 30 * time.Minute
	passiveRefreshInterval    = 10 * time.Minute
	paidExhaustedCooldown     = 10 * time.Minute
	transientBaseCooldown     = 30 * time.Second
	transientMaxCooldown      = 5 * time.Minute
)

type fallbackCandidate struct {
	model     string
	allowPaid bool
}

type fallbackStickyState struct {
	current    string
	generation uint64
}

type channelBreakerState struct {
	consecutive int
	strikes     int
	openUntil   time.Time
}

type persistedCooldowns struct {
	Cooldowns         []persistedCooldownEntry `json:"cooldowns,omitempty"`
	UpstreamCooldowns []persistedCooldownEntry `json:"upstream_cooldowns,omitempty"`
}

type persistedCooldownEntry struct {
	Owner   string    `json:"owner"`
	Model   string    `json:"model"`
	Reason  string    `json:"reason,omitempty"`
	ResetAt time.Time `json:"reset_at"`
}

func DefaultCooldownsPath() string {
	if override := strings.TrimSpace(os.Getenv(cooldownsPathEnv)); override != "" {
		return override
	}
	if testing.Testing() {
		return ""
	}
	return filepath.Join("data", "cpa-workbuddy", "cooldowns.json")
}

func (s *Service) loadCooldownsFromFile(path string) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return
	}
	var data persistedCooldowns
	if json.Unmarshal(raw, &data) != nil {
		return
	}
	now := time.Now()
	s.cooldownMu.Lock()
	defer s.cooldownMu.Unlock()
	for _, entry := range data.Cooldowns {
		if !entry.ResetAt.After(now) || entry.Owner == "" || entry.Model == "" {
			continue
		}
		if s.cooldowns == nil {
			s.cooldowns = make(map[modelCooldownKey]ModelCooldown)
		}
		s.cooldowns[modelCooldownKey{owner: entry.Owner, model: entry.Model}] = ModelCooldown{
			Model: entry.Model, Reason: entry.Reason, ResetAt: entry.ResetAt.UTC(),
		}
	}
	for _, entry := range data.UpstreamCooldowns {
		if !entry.ResetAt.After(now) || entry.Owner == "" || entry.Model == "" {
			continue
		}
		if s.upstreamCooldowns == nil {
			s.upstreamCooldowns = make(map[modelCooldownKey]ModelCooldown)
		}
		s.upstreamCooldowns[modelCooldownKey{owner: entry.Owner, model: entry.Model}] = ModelCooldown{
			Model: entry.Model, Reason: entry.Reason, ResetAt: entry.ResetAt.UTC(),
		}
	}
}

func (s *Service) saveCooldownsLocked(now time.Time) {
	if s.cooldownsPath == "" {
		return
	}
	var data persistedCooldowns
	for k, v := range s.cooldowns {
		if v.ResetAt.After(now) {
			data.Cooldowns = append(data.Cooldowns, persistedCooldownEntry{
				Owner: k.owner, Model: k.model, Reason: v.Reason, ResetAt: v.ResetAt.UTC(),
			})
		}
	}
	for k, v := range s.upstreamCooldowns {
		if v.ResetAt.After(now) {
			data.UpstreamCooldowns = append(data.UpstreamCooldowns, persistedCooldownEntry{
				Owner: k.owner, Model: k.model, Reason: v.Reason, ResetAt: v.ResetAt.UTC(),
			})
		}
	}
	encoded, err := json.MarshalIndent(data, "", "  ")
	if err != nil {
		return
	}
	encoded = append(encoded, '\n')
	dir := filepath.Dir(s.cooldownsPath)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return
	}
	tmp, err := os.CreateTemp(dir, ".cooldowns-*.json.tmp")
	if err != nil {
		return
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(encoded); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return
	}
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return
	}
	if err := os.Rename(tmpName, s.cooldownsPath); err != nil {
		_ = os.Remove(tmpName)
	}
}

func parseModelCSV(csv string, exclude string) []string {
	var out []string
	seen := make(map[string]bool)
	if exclude != "" {
		seen[exclude] = true
	}
	for _, raw := range strings.Split(csv, ",") {
		id := strings.TrimSpace(raw)
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, id)
	}
	return out
}

func matchesFallbackPrimary(requestedModel string, stored credential, authID string, cfg PluginConfig) bool {
	primaryCSV := strings.TrimSpace(cfg.FallbackPrimaryModels)
	if primaryCSV == "" {
		return requestedModel == fallbackPrimaryModel
	}
	for _, raw := range strings.Split(primaryCSV, ",") {
		pattern := strings.TrimSpace(raw)
		if pattern == "" {
			continue
		}
		if pattern == "*" {
			if stored.ModelDiscoveryFailure == "" && validModelSnapshot(stored.ModelSnapshot, authID, stored.Site) {
				if cm := accountChatModel(stored, authID, requestedModel); catalogModelIsFree(cm) {
					return true
				}
				if modelFreeHistoryMatches(stored.ModelSnapshot.FreeHistory, cfg.SmartModelAggregation, requestedModel) {
					return true
				}
			}
			continue
		}
		if pattern == requestedModel {
			return true
		}
	}
	return false
}

// fallbackChainFor builds the ordered per-account fallback candidates for
// matching primary requests from the active PluginConfig.
func fallbackChainFor(siteID, requestedModel string, cfg PluginConfig) []fallbackCandidate {
	if siteID != "workbuddy-ai" && siteID != "workbuddy" {
		return nil
	}
	mode := strings.ToLower(strings.TrimSpace(cfg.FallbackMode))
	if mode == "" || mode == FallbackModeOff {
		return nil
	}
	freeExtras := parseModelCSV(cfg.FallbackFreeModels, requestedModel)
	paidModel := strings.TrimSpace(cfg.FallbackPaidModel)

	addFree := func(dst []fallbackCandidate) []fallbackCandidate {
		for _, m := range freeExtras {
			dst = append(dst, fallbackCandidate{model: m, allowPaid: false})
		}
		return dst
	}
	addPaid := func(dst []fallbackCandidate) []fallbackCandidate {
		if paidModel != "" && paidModel != requestedModel {
			dst = append(dst, fallbackCandidate{model: paidModel, allowPaid: true})
		}
		return dst
	}

	chain := []fallbackCandidate{{model: requestedModel, allowPaid: false}}
	switch mode {
	case FallbackModeNovice:
		chain = addFree(chain)
	case FallbackModeAdvanced:
		chain = addFree(chain)
		chain = addPaid(chain)
	case FallbackModePure:
		chain = addPaid(chain)
	case FallbackModeSmart:
		chain = addPaid(chain)
		chain = addFree(chain)
	default:
		return nil
	}
	if len(chain) <= 1 {
		return nil
	}
	return chain
}

func (s *Service) fallbackCandidates(req executorRequest) ([]fallbackCandidate, string, bool) {
	cfg := s.Config()
	if cfg.FallbackMode == "" || cfg.FallbackMode == FallbackModeOff {
		return nil, "", false
	}
	stored, _, _, err := credentialFromJSON(req.StorageJSON)
	if err != nil {
		return nil, "", false
	}
	chosen, err := credentialSite(stored)
	if err != nil {
		return nil, "", false
	}
	requestedModel, matches := s.resolveChatModel(chosen, req.Model)
	if !matches {
		return nil, "", false
	}
	if !matchesFallbackPrimary(requestedModel, stored, req.AuthID, cfg) {
		return nil, "", false
	}
	chain := fallbackChainFor(chosen.id, requestedModel, cfg)
	if len(chain) == 0 {
		return nil, "", false
	}
	if stored.ModelDiscoveryFailure == "" && validModelSnapshot(stored.ModelSnapshot, req.AuthID, stored.Site) {
		catalogByID := make(map[string]CatalogModel, len(stored.ModelSnapshot.Models))
		for _, m := range stored.ModelSnapshot.Models {
			catalogByID[m.ID] = m
		}
		filtered := make([]fallbackCandidate, 0, len(chain)+4)
		seen := make(map[string]bool, len(chain)+4)
		for _, cand := range chain {
			if !cand.allowPaid && strings.EqualFold(cand.model, "auto") {
				for _, m := range stored.ModelSnapshot.Models {
					if m.ID == requestedModel || seen[m.ID] || !catalogModelIsFree(&m) {
						continue
					}
					seen[m.ID] = true
					filtered = append(filtered, fallbackCandidate{model: m.ID, allowPaid: false})
				}
				continue
			}
			if seen[cand.model] {
				continue
			}
			cm, ok := catalogByID[cand.model]
			if !ok {
				continue
			}
			// Safety: if a model in fallback_free_models is no longer free on this account, skip it instead of burning credits!
			if !cand.allowPaid && cand.model != requestedModel && !catalogModelIsFree(&cm) {
				continue
			}
			seen[cand.model] = true
			filtered = append(filtered, cand)
		}
		if len(filtered) > 1 {
			return filtered, requestedModel, true
		}
		return nil, "", false
	}
	return chain, requestedModel, true
}

func (s *Service) orderWithSticky(authID, primaryModel string, candidates []fallbackCandidate) ([]fallbackCandidate, uint64) {
	if len(candidates) <= 1 || strings.TrimSpace(authID) == "" {
		return candidates, 0
	}
	key := modelCooldownKey{owner: strings.TrimSpace(authID), model: strings.TrimSpace(primaryModel)}
	s.cooldownMu.Lock()
	st := s.fallbackSticky[key]
	s.cooldownMu.Unlock()
	if st.current == "" || st.current == candidates[0].model {
		return candidates, st.generation
	}
	idx := -1
	for i := 1; i < len(candidates); i++ {
		if candidates[i].model == st.current {
			idx = i
			break
		}
	}
	if idx <= 1 {
		return candidates, st.generation
	}
	// Keep primary first (tried immediately when its cooldown expires), then
	// promote the sticky healthy fallback right behind it.
	out := make([]fallbackCandidate, 0, len(candidates))
	out = append(out, candidates[0], candidates[idx])
	for i := 1; i < len(candidates); i++ {
		if i != idx {
			out = append(out, candidates[i])
		}
	}
	return out, st.generation
}

func (s *Service) updateFallbackSticky(authID, primaryModel, nextModel string, expectedGen uint64) {
	if s == nil || strings.TrimSpace(authID) == "" || strings.TrimSpace(primaryModel) == "" || strings.TrimSpace(nextModel) == "" {
		return
	}
	key := modelCooldownKey{owner: strings.TrimSpace(authID), model: strings.TrimSpace(primaryModel)}
	s.cooldownMu.Lock()
	defer s.cooldownMu.Unlock()
	cur := s.fallbackSticky[key]
	if cur.generation != expectedGen {
		return
	}
	if cur.current == nextModel {
		return
	}
	if s.fallbackSticky == nil {
		s.fallbackSticky = make(map[modelCooldownKey]fallbackStickyState)
	}
	s.fallbackSticky[key] = fallbackStickyState{current: nextModel, generation: cur.generation + 1}
}

func (s *Service) recordUpstreamSuccess(authID, upstreamModel string) {
	if s == nil || strings.TrimSpace(authID) == "" {
		return
	}
	s.cooldownMu.Lock()
	defer s.cooldownMu.Unlock()
	owner := strings.TrimSpace(authID)
	if model := strings.TrimSpace(upstreamModel); model != "" {
		key := modelCooldownKey{owner: owner, model: model}
		delete(s.upstreamStrikes, key)
	}
	if s.channelBreaker != nil {
		delete(s.channelBreaker, owner)
	}
}

func (s *Service) recordUpstreamCooldown(authID, upstreamModel string, err *Error) {
	if s == nil || err == nil || err.NoRetry || strings.TrimSpace(authID) == "" || strings.TrimSpace(upstreamModel) == "" {
		return
	}
	switch err.Code {
	case "upstream_queue_waiting", "tool_schema_invalid", "model_param_invalid",
		"invalid_image_data", "tool_sequence_mismatch", "reasoning_effort_required", "empty_content":
		return
	}
	now := time.Now()
	key := modelCooldownKey{owner: strings.TrimSpace(authID), model: strings.TrimSpace(upstreamModel)}

	s.cooldownMu.Lock()
	if s.upstreamStrikes == nil {
		s.upstreamStrikes = make(map[modelCooldownKey]int)
	}
	var resetAt time.Time
	switch {
	case !err.modelResetAt.IsZero() && err.modelResetAt.After(now):
		resetAt = err.modelResetAt
		s.upstreamStrikes[key] = 0
	case err.UpstreamCode == "14018" || err.Code == "credit_package_exhausted":
		resetAt = now.Add(paidExhaustedCooldown)
		s.upstreamStrikes[key] = 0
	case err.UpstreamCode == "11102" || err.Code == "model_not_found":
		// Short negative TTL (2m -> 4m -> 8m -> 10m cap) to avoid locking healthy pools.
		strikes := s.upstreamStrikes[key]
		s.upstreamStrikes[key] = strikes + 1
		delay := modelNotFoundBaseTTL << min(strikes, 3)
		if delay > modelNotFoundMaxTTL {
			delay = modelNotFoundMaxTTL
		}
		resetAt = now.Add(delay)
	default:
		strikes := s.upstreamStrikes[key]
		s.upstreamStrikes[key] = strikes + 1
		delay := transientBaseCooldown << min(strikes, 4)
		if delay > transientMaxCooldown {
			delay = transientMaxCooldown
		}
		if err.RetryAfter != "" {
			if sec, parseErr := strconv.ParseInt(err.RetryAfter, 10, 64); parseErr == nil && sec > 0 {
				hint := time.Duration(sec) * time.Second
				if hint > delay {
					delay = hint
				}
			}
		}
		resetAt = now.Add(delay)
	}
	if resetAt.Sub(now) > chatQuotaResetLimit {
		resetAt = now.Add(chatQuotaResetLimit)
	}
	entry := ModelCooldown{
		Model:   key.model,
		Reason:  strings.TrimSpace(err.UpstreamCode),
		ResetAt: resetAt.UTC(),
	}
	if entry.Reason == "" {
		entry.Reason = err.Code
	}
	if s.upstreamCooldowns == nil {
		s.upstreamCooldowns = make(map[modelCooldownKey]ModelCooldown)
	}
	s.upstreamCooldowns[key] = entry
	for k, v := range s.upstreamCooldowns {
		if !v.ResetAt.After(now) {
			delete(s.upstreamCooldowns, k)
		}
	}
	s.saveCooldownsLocked(now)
	s.cooldownMu.Unlock()

	if err.UpstreamCode == "14018" || err.Code == "credit_package_exhausted" {
		s.markCachedCreditsExhausted(authID)
	}
	s.recordModelCooldown(authID, upstreamModel, err)
}

func (s *Service) upstreamCooldown(authID, upstreamModel string, now time.Time) (ModelCooldown, bool) {
	if s == nil || strings.TrimSpace(authID) == "" || strings.TrimSpace(upstreamModel) == "" {
		return ModelCooldown{}, false
	}
	key := modelCooldownKey{owner: strings.TrimSpace(authID), model: strings.TrimSpace(upstreamModel)}
	s.cooldownMu.Lock()
	defer s.cooldownMu.Unlock()
	entry, ok := s.upstreamCooldowns[key]
	if !ok {
		return ModelCooldown{}, false
	}
	if !entry.ResetAt.After(now) {
		delete(s.upstreamCooldowns, key)
		return ModelCooldown{}, false
	}
	return entry, true
}

func hasRemainingFreeCandidate(rest []fallbackCandidate) bool {
	for _, cand := range rest {
		if !cand.allowPaid {
			return true
		}
	}
	return false
}

func shouldAdvanceFallback(httpErr *Error, hasRemainingFree bool) bool {
	if httpErr == nil || httpErr.NoRetry {
		return false
	}
	switch httpErr.Code {
	case "account_restricted", "restriction_wave_paused", "client_version_rejected", "context_length_exceeded",
		"invalid_request", "unsupported_feature", "request_cancelled",
		"channel_breaker_open", "thinking_signature_rejected",
		"tool_schema_invalid", "model_param_invalid", "invalid_image_data",
		"tool_sequence_mismatch", "reasoning_effort_required", "empty_content":
		return false
	}
	if httpErr.HTTPStatus == http.StatusUnauthorized || httpErr.UpstreamCode == "11140" || httpErr.UpstreamCode == "10085" {
		return false
	}
	if httpErr.UpstreamCode == "14018" || httpErr.Code == "credit_package_exhausted" {
		return hasRemainingFree
	}
	if httpErr.CredentialScoped {
		return false
	}
	if httpErr.UpstreamCode == "6004" || httpErr.UpstreamCode == "14003" {
		return true
	}
	if httpErr.HTTPStatus == http.StatusTooManyRequests || httpErr.HTTPStatus >= 500 {
		return true
	}
	switch httpErr.Code {
	case "upstream_unavailable", "upstream_timeout", "first_event_timeout",
		"upstream_stream_error", "upstream_stream_incomplete", "upstream_stream_failed",
		"transient_rate_limit", "rate_limit_exceeded",
		"upstream_queue_waiting", "model_not_found", "model_account_blocked",
		"provider_overloaded", "content_filter_refusal":
		return true
	}
	return false
}

func (s *Service) checkChannelBreaker(authID string) *Error {
	owner := strings.TrimSpace(authID)
	if s == nil || owner == "" {
		return nil
	}
	now := time.Now()
	s.cooldownMu.Lock()
	st, ok := s.channelBreaker[owner]
	s.cooldownMu.Unlock()
	if !ok || !st.openUntil.After(now) {
		return nil
	}
	rem := st.openUntil.Sub(now)
	secs := int64(rem / time.Second)
	if rem%time.Second != 0 {
		secs++
	}
	if secs < 1 {
		secs = 1
	}
	return &Error{
		Code:             "channel_breaker_open",
		Message:          fmt.Sprintf("WorkBuddy account paused temporarily after repeated 11128 channel rejections; retry after %ds", secs),
		HTTPStatus:       http.StatusTooManyRequests,
		UpstreamCode:     "11128",
		RetryAfter:       strconv.FormatInt(secs, 10),
		CredentialScoped: true,
	}
}

func (s *Service) noteChannelRejection(authID string, call func(string, []byte) ([]byte, error), callbackID string) {
	owner := strings.TrimSpace(authID)
	if s == nil || owner == "" {
		return
	}
	now := time.Now()
	s.cooldownMu.Lock()
	if s.channelBreaker == nil {
		s.channelBreaker = make(map[string]channelBreakerState)
	}
	st := s.channelBreaker[owner]
	st.consecutive++
	tripped := false
	var pause time.Duration
	if st.consecutive >= channelBreakerThreshold {
		st.consecutive = 0
		pause = channelBreakerBaseBackoff << min(st.strikes, 3)
		if pause > channelBreakerMaxBackoff {
			pause = channelBreakerMaxBackoff
		}
		st.strikes++
		st.openUntil = now.Add(pause)
		tripped = true
	}
	s.channelBreaker[owner] = st
	s.cooldownMu.Unlock()
	if tripped {
		emitHostLog(call, callbackID, "warn", "WorkBuddy account 11128 circuit breaker opened", map[string]any{
			"auth_id":    owner,
			"paused_for": pause.String(),
		})
	}
}

func (s *Service) maybeSchedulePassiveCatalogRefresh(authID, callbackID string) {
	owner := strings.TrimSpace(authID)
	hostCall := s.currentHostCall()
	if s == nil || owner == "" || hostCall == nil {
		return
	}
	now := time.Now()
	s.cooldownMu.Lock()
	if s.passiveRefreshAt == nil {
		s.passiveRefreshAt = make(map[string]time.Time)
	}
	if last, ok := s.passiveRefreshAt[owner]; ok && now.Sub(last) < passiveRefreshInterval {
		s.cooldownMu.Unlock()
		return
	}
	s.passiveRefreshAt[owner] = now
	s.cooldownMu.Unlock()

	bgCtx, finish, err := s.begin(context.Background(), 30*time.Second)
	if err != nil {
		return
	}
	go func() {
		defer finish()
		entries, listErr := hostAuthList(hostCall)
		if listErr != nil {
			return
		}
		for _, entry := range entries {
			if strings.TrimSpace(entry.ID) != owner || strings.TrimSpace(entry.AuthIndex) == "" {
				continue
			}
			_, _ = s.fetchAccountModels(bgCtx, callbackID, hostCall, entry.AuthIndex, true)
			return
		}
	}()
}

func attachResolvedModelHeader(resp any, resolvedModel string) any {
	switch r := resp.(type) {
	case ExecutorResponse:
		if r.Headers == nil {
			r.Headers = make(map[string][]string)
		}
		r.Headers["X-Resolved-Model"] = []string{resolvedModel}
		return r
	case executorStreamResponse:
		if r.Headers == nil {
			r.Headers = make(map[string][]string)
		}
		r.Headers["X-Resolved-Model"] = []string{resolvedModel}
		return r
	default:
		return resp
	}
}

func (s *Service) executeWithFallback(ctx context.Context, req executorRequest, streaming bool, call func(string, []byte) ([]byte, error), candidates []fallbackCandidate, primaryModel string) (any, error) {
	if breakerErr := s.checkChannelBreaker(req.AuthID); breakerErr != nil {
		return nil, breakerErr
	}
	ctx, rawFinish, err := s.begin(ctx, 1200*time.Second)
	if err != nil {
		return nil, err
	}
	finish := sync.OnceFunc(rawFinish)
	mode := s.Config().FallbackMode
	var earliestReset time.Time
	var lastErr error
	recordEarliest := func(t time.Time) {
		if t.IsZero() {
			return
		}
		if earliestReset.IsZero() || t.Before(earliestReset) {
			earliestReset = t
		}
	}

	ordered, stickyGen := s.orderWithSticky(req.AuthID, primaryModel, candidates)
	for i, cand := range ordered {
		now := time.Now()
		if cd, cooled := s.upstreamCooldown(req.AuthID, cand.model, now); cooled {
			recordEarliest(cd.ResetAt)
			continue
		}
		// Only bypass free_model_guard when explicitly routing to an allowed paid fallback target.
		prepared, prepErr := s.prepareChatWithOverride(req, cand.model, cand.allowPaid, call)
		if prepErr != nil {
			lastErr = prepErr
			continue
		}
		if guardErr := s.enforceCreditGuard(ctx, req, call, prepared); guardErr != nil {
			lastErr = guardErr
			continue
		}

		moreFree := hasRemainingFreeCandidate(ordered[i+1:])
		resp, execErr, advance := s.runPreparedChat(ctx, req, streaming, call, prepared, finish, true, moreFree)
		if execErr == nil {
			if cand.model != primaryModel {
				resp = attachResolvedModelHeader(resp, cand.model)
				s.updateFallbackSticky(req.AuthID, primaryModel, cand.model, stickyGen)
			} else {
				s.updateFallbackSticky(req.AuthID, primaryModel, primaryModel, stickyGen)
			}
			return resp, nil
		}
		if !advance {
			finish()
			return nil, execErr
		}
		lastErr = execErr
		var wbErr *Error
		if errors.As(execErr, &wbErr) {
			s.recordUpstreamCooldown(req.AuthID, cand.model, wbErr)
			if wbErr.UpstreamCode == "6004" {
				recordEarliest(wbErr.modelResetAt)
			}
			emitHostLog(call, req.HostCallbackID, "info", "WorkBuddy per-account fallback advancing to next model", map[string]any{
				"auth_id":       req.AuthID,
				"fallback_mode": mode,
				"from_model":    cand.model,
				"reason":        nonEmptyOr(wbErr.UpstreamCode, wbErr.Code),
			})
		}
	}

	finish()
	now := time.Now()
	if !earliestReset.IsZero() && earliestReset.After(now) {
		exhausted := &Error{
			Code:         "transient_rate_limit",
			Message:      fmt.Sprintf("WorkBuddy fallback chain (%s) exhausted for %s; earliest reset at %s (upstream code 6004)", mode, req.Model, earliestReset.UTC().Format(time.RFC3339)),
			HTTPStatus:   http.StatusTooManyRequests,
			RetryAfter:   retryAfterUntil(earliestReset, now),
			UpstreamCode: "6004",
			modelResetAt: earliestReset.UTC(),
		}
		return nil, s.noteModelCooldown(req.AuthID, req.Model, exhausted)
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, failure("transient_rate_limit", "WorkBuddy fallback chain exhausted", http.StatusTooManyRequests)
}
