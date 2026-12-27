package workbuddy

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"
)

const fallbackPrimaryModel = "deepseek-v4.1-flash"

type fallbackCandidate struct {
	model     string
	allowPaid bool
}

func parseFallbackFreeList(csv string) []string {
	var out []string
	seen := map[string]bool{fallbackPrimaryModel: true}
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

// fallbackChainFor builds the ordered per-account fallback candidates for
// international deepseek-v4.1-flash requests from the active PluginConfig.
func fallbackChainFor(siteID, requestedModel string, cfg PluginConfig) []fallbackCandidate {
	if (siteID != "workbuddy-ai" && siteID != "workbuddy") || requestedModel != fallbackPrimaryModel {
		return nil
	}
	mode := strings.ToLower(strings.TrimSpace(cfg.FallbackMode))
	if mode == "" || mode == FallbackModeOff {
		return nil
	}
	freeExtras := parseFallbackFreeList(cfg.FallbackFreeModels)
	paidModel := strings.TrimSpace(cfg.FallbackPaidModel)

	addFree := func(dst []fallbackCandidate) []fallbackCandidate {
		for _, m := range freeExtras {
			dst = append(dst, fallbackCandidate{model: m, allowPaid: false})
		}
		return dst
	}
	addPaid := func(dst []fallbackCandidate) []fallbackCandidate {
		if paidModel != "" && paidModel != fallbackPrimaryModel {
			dst = append(dst, fallbackCandidate{model: paidModel, allowPaid: true})
		}
		return dst
	}

	chain := []fallbackCandidate{{model: fallbackPrimaryModel, allowPaid: false}}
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

func (s *Service) fallbackCandidates(req executorRequest) ([]fallbackCandidate, bool) {
	cfg := s.Config()
	if cfg.FallbackMode == "" || cfg.FallbackMode == FallbackModeOff {
		return nil, false
	}
	stored, _, _, err := credentialFromJSON(req.StorageJSON)
	if err != nil {
		return nil, false
	}
	chosen, err := credentialSite(stored)
	if err != nil {
		return nil, false
	}
	requestedModel, matches := s.resolveChatModel(chosen, req.Model)
	if !matches {
		return nil, false
	}
	chain := fallbackChainFor(chosen.id, requestedModel, cfg)
	if len(chain) == 0 {
		return nil, false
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
					if m.ID == fallbackPrimaryModel || seen[m.ID] || !catalogModelIsFree(&m) {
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
			if !cand.allowPaid && cand.model != fallbackPrimaryModel && !catalogModelIsFree(&cm) {
				continue
			}
			seen[cand.model] = true
			filtered = append(filtered, cand)
		}
		if len(filtered) > 1 {
			return filtered, true
		}
		return nil, false
	}
	return chain, true
}

func (s *Service) recordUpstreamCooldown(authID, upstreamModel string, err *Error) {
	if s == nil || err == nil || strings.TrimSpace(authID) == "" || strings.TrimSpace(upstreamModel) == "" {
		return
	}
	now := time.Now()
	resetAt := err.modelResetAt
	if resetAt.IsZero() || !resetAt.After(now) {
		resetAt = now.Add(5 * time.Minute)
	}
	if resetAt.Sub(now) > chatQuotaResetLimit {
		resetAt = now.Add(chatQuotaResetLimit)
	}
	entry := ModelCooldown{
		Model:   strings.TrimSpace(upstreamModel),
		Reason:  strings.TrimSpace(err.UpstreamCode),
		ResetAt: resetAt.UTC(),
	}
	key := modelCooldownKey{owner: strings.TrimSpace(authID), model: entry.Model}
	s.cooldownMu.Lock()
	if s.upstreamCooldowns == nil {
		s.upstreamCooldowns = make(map[modelCooldownKey]ModelCooldown)
	}
	s.upstreamCooldowns[key] = entry
	for k, v := range s.upstreamCooldowns {
		if !v.ResetAt.After(now) {
			delete(s.upstreamCooldowns, k)
		}
	}
	s.cooldownMu.Unlock()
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

func shouldAdvanceFallback(httpErr *Error) bool {
	if httpErr == nil || httpErr.CredentialScoped {
		return false
	}
	if httpErr.UpstreamCode == "6004" || httpErr.UpstreamCode == "14018" {
		return true
	}
	if httpErr.Code == "credit_package_exhausted" {
		return true
	}
	return false
}

func (s *Service) executeWithFallback(ctx context.Context, req executorRequest, streaming bool, call func(string, []byte) ([]byte, error), candidates []fallbackCandidate) (any, error) {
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

	for _, cand := range candidates {
		now := time.Now()
		if cd, cooled := s.upstreamCooldown(req.AuthID, cand.model, now); cooled {
			recordEarliest(cd.ResetAt)
			continue
		}
		// Only bypass free_model_guard when explicitly routing to an allowed paid fallback target.
		prepared, prepErr := s.prepareChatWithOverride(req, cand.model, cand.allowPaid)
		if prepErr != nil {
			lastErr = prepErr
			continue
		}
		if guardErr := s.enforceCreditGuard(ctx, req, call, prepared); guardErr != nil {
			lastErr = guardErr
			continue
		}

		resp, execErr, advance := s.runPreparedChat(ctx, req, streaming, call, prepared, finish, true)
		if execErr == nil {
			return resp, nil
		}
		if !advance {
			finish()
			return nil, execErr
		}
		lastErr = execErr
		var wbErr *Error
		if errors.As(execErr, &wbErr) {
			if wbErr.UpstreamCode == "6004" || wbErr.UpstreamCode == "14018" || wbErr.Code == "credit_package_exhausted" {
				s.recordUpstreamCooldown(req.AuthID, cand.model, wbErr)
				if wbErr.UpstreamCode == "6004" {
					recordEarliest(wbErr.modelResetAt)
				}
			}
			emitHostLog(call, req.HostCallbackID, "info", "WorkBuddy per-account fallback advancing to next model", map[string]any{
				"auth_id":       req.AuthID,
				"fallback_mode": mode,
				"from_model":    cand.model,
				"reason":        wbErr.UpstreamCode,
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
