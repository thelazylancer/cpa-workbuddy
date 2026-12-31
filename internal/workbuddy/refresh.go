package workbuddy

import (
	"context"
	"errors"
	"maps"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	refreshLead                  = 5 * time.Minute
	refreshResultLifetime        = time.Minute
	refreshUncertainLifetime     = 10 * time.Minute
	refreshHTTPTimeout           = 30 * time.Second
	refreshRateLimitMinWait      = 300 * time.Second
	refreshRateLimitMaxWait      = 21600 * time.Second
	refreshRateLimitTrustMaxWait = 24 * time.Hour
)

type refreshRequest struct {
	AuthID         string
	AuthProvider   string
	StorageJSON    []byte
	Metadata       map[string]any
	HostCallbackID string `json:"host_callback_id"`
}

// RefreshResponse follows CPA's existing auth.refresh response contract.
type RefreshResponse struct {
	Auth             AuthData
	NextRefreshAfter time.Time
}

type rotationKey struct {
	refresh    string
	generation string
}
type tokenRotation struct {
	sourceAccess string
	next         credential
	at           time.Time
}

type refreshAccount struct {
	gate             chan struct{}
	results          map[rotationKey]*tokenRotation
	rateLimitedUntil map[rotationKey]time.Time
	unsaved          map[string]struct{}
	revoked          map[string]struct{}
	uncertain        map[string]time.Time
}

func checkedAuth(id, authProvider string, raw []byte, metadata map[string]any) (AuthData, error) {
	stored, fields, handled, err := credentialFromJSON(raw)
	if err != nil {
		return AuthData{}, err
	}
	if authProvider != provider || !handled {
		return AuthData{}, failure("invalid_credentials", "refresh requires WorkBuddy browser credentials", 400)
	}
	maps.Copy(fields, metadata)
	auth, err := authFromCredential(stored, fields)
	if err != nil {
		return AuthData{}, err
	}
	if id != auth.ID {
		return AuthData{}, failure("identity_mismatch", "credential scope does not match the selected account", 400)
	}
	return auth, nil
}

func mergeCredentialTokens(base, next credential) credential {
	base.AccessToken = next.AccessToken
	base.RefreshToken = next.RefreshToken
	base.Domain = next.Domain
	base.TokenType = next.TokenType
	base.ExpiresAt = next.ExpiresAt
	base.RefreshExpiresAt = next.RefreshExpiresAt
	base.Generation = next.Generation
	if base.DeviceID == "" && next.DeviceID != "" {
		base.DeviceID = next.DeviceID
	}
	if base.ModelSnapshot == nil || next.ModelSnapshot != nil && !base.ModelSnapshot.CapturedAt.After(next.ModelSnapshot.CapturedAt) {
		base.ModelSnapshot = next.ModelSnapshot
		base.ModelDiscoveryFailure = next.ModelDiscoveryFailure
	}
	return base
}

func rotatedAuth(base AuthData, next credential) (AuthData, error) {
	stored, metadata, _, err := credentialFromJSON(base.StorageJSON)
	if err != nil {
		return AuthData{}, err
	}
	maps.Copy(metadata, base.Metadata)
	return authFromCredential(mergeCredentialTokens(stored, next), metadata)
}

func refreshFailure(err error) error {
	if detail, ok := errors.AsType[*upstreamError](err); ok {
		if detail.authReason == "auth_gateway_unavailable" {
			return failure("auth_gateway_unavailable", "WorkBuddy authentication gateway is temporarily unavailable", 503)
		}
		if detail.status == http.StatusRequestTimeout {
			return failure("refresh_timeout", "WorkBuddy token refresh timed out", 504)
		}
		if detail.authReason == "invalid_grant" || detail.authReason == "revoked" {
			return failure("invalid_grant", "WorkBuddy refused the refresh grant; sign in again", 401)
		}
		if detail.status == 401 || detail.code == 11001 || detail.code == 12153 {
			return failure("refresh_rejected", "WorkBuddy refused the refresh token; sign in again", 401)
		}
		if detail.status == 429 {
			errOut := &Error{
				Code:       "refresh_rate_limited",
				Message:    "WorkBuddy token refresh was rate limited",
				HTTPStatus: 429,
				RetryAfter: formatClampedRefreshRetryAfter(detail.retryAfter),
			}
			return errOut
		}
		if detail.status >= 400 && detail.status < 500 {
			return failure("refresh_failed", "WorkBuddy token refresh was refused", detail.status)
		}
		return failure("refresh_failed", "WorkBuddy token refresh failed", 502)
	}
	if detail, ok := errors.AsType[*Error](err); ok {
		if detail.Code == "login_cancelled" {
			return failure("request_cancelled", "WorkBuddy token refresh was cancelled or expired", 408)
		}
		return detail
	}
	return failure("refresh_failed", "WorkBuddy token refresh failed", 502)
}

func canAttemptRenew(stored credential) bool {
	if strings.TrimSpace(stored.RefreshToken) == "" {
		return false
	}
	return stored.RefreshExpiresAt == nil || time.Now().Before(*stored.RefreshExpiresAt)
}

// renew shares a short-lived upstream result only within the supplied account
// and login generation. The host Manager owns installation and persistence.
func (s *Service) renew(ctx context.Context, auth AuthData, callbackID string, call func(string, []byte) ([]byte, error)) (AuthData, error) {
	nextAuth, _, _, err := s.renewAccount(ctx, auth, callbackID, call, false)
	return nextAuth, err
}

func (s *Service) renewWithDiscovery(ctx context.Context, auth AuthData, callbackID string, call func(string, []byte) ([]byte, error)) (ModelResponse, error) {
	nextAuth, resp, discovered, err := s.renewAccount(ctx, auth, callbackID, call, true)
	if err != nil {
		return ModelResponse{}, err
	}
	if !discovered {
		resp, err = s.discoverModelsWithoutRenew(ctx, authModelRequest{
			AuthID:         nextAuth.ID,
			AuthProvider:   nextAuth.Provider,
			StorageJSON:    nextAuth.StorageJSON,
			Metadata:       nextAuth.Metadata,
			HostCallbackID: callbackID,
		}, call)
		if err != nil {
			return ModelResponse{}, err
		}
		if resp.AuthUpdate.ID != "" {
			nextAuth = resp.AuthUpdate
		}
	}
	if resp.AuthUpdate.ID == "" {
		resp.AuthUpdate = nextAuth
	}
	return resp, nil
}

func (s *Service) renewAccount(ctx context.Context, auth AuthData, callbackID string, call func(string, []byte) ([]byte, error), captureDiscovery bool) (AuthData, ModelResponse, bool, error) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return AuthData{}, ModelResponse{}, false, failure("service_closed", "WorkBuddy service is closed", 503)
	}
	if s.refreshes == nil {
		s.refreshes = make(map[string]*refreshAccount)
	}
	account := s.refreshes[auth.ID]
	if account == nil {
		account = &refreshAccount{
			gate:             make(chan struct{}, 1),
			results:          make(map[rotationKey]*tokenRotation),
			rateLimitedUntil: make(map[rotationKey]time.Time),
			unsaved:          make(map[string]struct{}),
			revoked:          make(map[string]struct{}),
			uncertain:        make(map[string]time.Time),
		}
		s.refreshes[auth.ID] = account
	}
	s.mu.Unlock()
	select {
	case account.gate <- struct{}{}:
		defer func() { <-account.gate }()
	case <-ctx.Done():
		return AuthData{}, ModelResponse{}, false, failure("request_cancelled", "WorkBuddy token refresh was cancelled or expired", 408)
	}
	if ctx.Err() != nil {
		return AuthData{}, ModelResponse{}, false, failure("request_cancelled", "WorkBuddy token refresh was cancelled or expired", 408)
	}
	stored, _, _, err := credentialFromJSON(auth.StorageJSON)
	if err != nil {
		return AuthData{}, ModelResponse{}, false, err
	}
	for key, result := range account.results {
		if time.Since(result.at) >= refreshResultLifetime {
			delete(account.results, key)
		}
	}
	nowCheck := time.Now()
	for k, until := range account.rateLimitedUntil {
		if !nowCheck.Before(until) {
			delete(account.rateLimitedUntil, k)
		}
	}
	for rt, until := range account.uncertain {
		if !nowCheck.Before(until) {
			delete(account.uncertain, rt)
		}
	}
	key := rotationKey{stored.RefreshToken, stored.Generation}
	if account.unsaved != nil {
		if _, blocked := account.unsaved[stored.RefreshToken]; blocked {
			return AuthData{}, ModelResponse{}, false, failure("refresh_rotation_unsaved", "WorkBuddy refresh token rotation was not saved; sign in again", 401)
		}
	}
	if account.revoked != nil {
		if _, blocked := account.revoked[stored.RefreshToken]; blocked {
			if adoptedAuth, adoptedCred, relogged, ok := s.tryAdoptRotatedFromHost(auth, stored, call); ok && (relogged || (adoptedCred.RefreshToken != "" && adoptedCred.RefreshToken != stored.RefreshToken)) {
				delete(account.revoked, stored.RefreshToken)
				if relogged {
					s.invalidateBillingCache(auth.ID, accountBillingKey(adoptedAuth.ID, ""))
				}
				account.results[key] = &tokenRotation{sourceAccess: stored.AccessToken, next: adoptedCred, at: time.Now()}
				return adoptedAuth, ModelResponse{}, false, nil
			}
			return AuthData{}, ModelResponse{}, false, failure("invalid_grant", "WorkBuddy refused the refresh grant; sign in again", 401)
		}
	}
	if cached := account.results[key]; cached != nil &&
		(cached.sourceAccess == stored.AccessToken || (cached.next.AccessToken == stored.AccessToken && cached.next.RefreshToken == stored.RefreshToken)) {
		nextAuth, err := rotatedAuth(auth, cached.next)
		return nextAuth, ModelResponse{}, false, err
	}
	if account.uncertain != nil {
		if until := account.uncertain[stored.RefreshToken]; !until.IsZero() && nowCheck.Before(until) {
			if adoptedAuth, adoptedCred, _, ok := s.tryAdoptRotatedFromHost(auth, stored, call); ok {
				delete(account.uncertain, stored.RefreshToken)
				account.results[key] = &tokenRotation{sourceAccess: stored.AccessToken, next: adoptedCred, at: time.Now()}
				return adoptedAuth, ModelResponse{}, false, nil
			}
			return AuthData{}, ModelResponse{}, false, failure("refresh_uncertain", "WorkBuddy token refresh outcome was uncertain; refusing to replay single-use refresh token", 502)
		}
	}
	if until := account.rateLimitedUntil[key]; !until.IsZero() && nowCheck.Before(until) {
		rem := until.Sub(nowCheck)
		secs := max(int64(1), int64((rem+time.Second-1)/time.Second))
		return AuthData{}, ModelResponse{}, false, &Error{
			Code:       "refresh_rate_limited",
			Message:    "WorkBuddy token refresh is backing off after rate limit",
			HTTPStatus: 429,
			RetryAfter: strconv.FormatInt(secs, 10),
		}
	}
	if stored.RefreshToken == "" {
		return AuthData{}, ModelResponse{}, false, failure("refresh_unavailable", "WorkBuddy credentials have no refresh token; sign in again", 401)
	}
	if stored.RefreshExpiresAt != nil && !time.Now().Before(*stored.RefreshExpiresAt) {
		return AuthData{}, ModelResponse{}, false, failure("refresh_expired", "WorkBuddy refresh token has expired; sign in again", 401)
	}
	chosen, err := credentialSite(stored)
	if err != nil {
		return AuthData{}, ModelResponse{}, false, err
	}
	if gateErr := s.sessionDead.check(chosen.id, time.Now()); gateErr != nil {
		return AuthData{}, ModelResponse{}, false, gateErr
	}
	headers, err := auth.RequestHeaders()
	if err != nil {
		return AuthData{}, ModelResponse{}, false, err
	}
	delete(headers, "Authorization")
	headers["X-Refresh-Token"] = []string{stored.RefreshToken}
	headers["X-Auth-Refresh-Source"] = []string{"plugin"}
	if tok := s.resolveDeviceTokenForSite(chosen.id, stored.UID); tok != "" {
		headers["X-Device-Token"] = []string{tok}
	}
	recordRateLimit := func(k rotationKey, retryAfter string) {
		wait := clampRefreshRateLimitWait(retryAfter)
		deadline := time.Now().Add(wait)
		if account.rateLimitedUntil == nil {
			account.rateLimitedUntil = make(map[rotationKey]time.Time)
		}
		if existing := account.rateLimitedUntil[k]; existing.After(deadline) {
			return
		}
		account.rateLimitedUntil[k] = deadline
	}
	markUncertain := func() {
		if account.uncertain == nil {
			account.uncertain = make(map[string]time.Time)
		}
		account.uncertain[stored.RefreshToken] = time.Now().Add(refreshUncertainLifetime)
	}
	markRevoked := func() {
		if account.revoked == nil {
			account.revoked = make(map[string]struct{})
		}
		account.revoked[stored.RefreshToken] = struct{}{}
	}
	refreshStartedAt := time.Now()
	var token tokenData
	// Run single-use RT rotation in a detached bounded context so caller
	// cancellation cannot abort the upstream exchange mid-flight without
	// persisting the rotated token or marking the RT uncertain.
	type refreshCallResult struct {
		token tokenData
		err   error
	}
	baseCtx := s.execCtx
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	detachedCtx, cancelDetached := context.WithTimeout(baseCtx, refreshHTTPTimeout)
	resCh := make(chan refreshCallResult, 1)
	s.jobs.Add(1)
	go func() {
		defer s.jobs.Done()
		defer cancelDetached()
		var got tokenData
		rErr := request(detachedCtx, chosen, callbackID, call, "POST", "/v2/plugin/auth/token/refresh", headers, []byte("{}"), &got)
		resCh <- refreshCallResult{token: got, err: rErr}
	}()
	var errRefresh error
	select {
	case res := <-resCh:
		token = res.token
		errRefresh = res.err
	case <-ctx.Done():
		markUncertain()
		// Wait briefly? No, return promptly to caller while detached goroutine
		// persists rotated token if the exchange already committed upstream.
		s.jobs.Add(1)
		go func() {
			defer s.jobs.Done()
			res := <-resCh
			if res.err != nil || !res.token.valid() {
				return
			}
			nowLate := time.Now()
			res.token.resolveExpiry(nowLate)
			if newUID := jwtUID(res.token.AccessToken); newUID != "" && stored.UID != "" && newUID != stored.UID {
				return
			}
			late := stored
			late.AccessToken = res.token.AccessToken
			if res.token.RefreshToken != "" {
				late.RefreshToken = res.token.RefreshToken
			}
			if res.token.Domain != "" {
				late.Domain = res.token.Domain
			}
			if res.token.TokenType != "" {
				late.TokenType = res.token.TokenType
			}
			late.ExpiresAt = time.UnixMilli(res.token.ExpiresAt).UTC()
			if res.token.RefreshExpiresAt > 0 {
				rexp := time.UnixMilli(res.token.RefreshExpiresAt).UTC()
				late.RefreshExpiresAt = &rexp
			} else if res.token.RefreshToken != "" && res.token.RefreshToken != stored.RefreshToken {
				late.RefreshExpiresAt = nil
			}
			saved := false
			if pAuth, pErr := rotatedAuth(auth, late); pErr == nil {
				if saveErr := hostAuthSaveCredential(call, hostAuthRecord{AuthIndex: "", FileName: auth.FileName, Stored: stored}, pAuth); saveErr == nil {
					saved = true
				}
			}
			s.mu.Lock()
			acct := s.refreshes[auth.ID]
			s.mu.Unlock()
			if acct != nil {
				select {
				case acct.gate <- struct{}{}:
					if saved {
						delete(acct.uncertain, stored.RefreshToken)
						acct.results[key] = &tokenRotation{sourceAccess: stored.AccessToken, next: late, at: time.Now()}
					} else if res.token.RefreshToken != "" && res.token.RefreshToken != stored.RefreshToken {
						if acct.unsaved == nil {
							acct.unsaved = make(map[string]struct{})
						}
						acct.unsaved[stored.RefreshToken] = struct{}{}
					}
					<-acct.gate
				default:
				}
			}
		}()
		return AuthData{}, ModelResponse{}, false, failure("request_cancelled", "WorkBuddy token refresh was cancelled or expired", 408)
	}
	if err := errRefresh; err != nil {
		if detail, ok := errors.AsType[*upstreamError](err); ok {
			if detail.status == 429 {
				recordRateLimit(key, detail.retryAfter)
			} else if detail.authReason != "auth_gateway_unavailable" && (detail.status == http.StatusRequestTimeout || detail.status >= http.StatusInternalServerError) {
				markUncertain()
			} else if detail.code == 12153 || detail.authReason == "invalid_grant" || detail.authReason == "revoked" {
				if adoptedAuth, adoptedCred, relogged, ok := s.tryAdoptRotatedFromHost(auth, stored, call); ok {
					// A concurrent re-login changed Generation: adopt the new session
					// directly and NEVER send its fresh RT to /token/refresh.
					if relogged {
						s.invalidateBillingCache(auth.ID, accountBillingKey(adoptedAuth.ID, ""))
						account.results[key] = &tokenRotation{sourceAccess: stored.AccessToken, next: adoptedCred, at: time.Now()}
						return adoptedAuth, ModelResponse{}, false, nil
					}
					if adoptedCred.ExpiresAt.After(time.Now().Add(refreshLead)) && adoptedCred.AccessToken != stored.AccessToken {
						account.results[key] = &tokenRotation{sourceAccess: stored.AccessToken, next: adoptedCred, at: time.Now()}
						return adoptedAuth, ModelResponse{}, false, nil
					}
					if adoptedCred.RefreshToken != "" && adoptedCred.RefreshToken != stored.RefreshToken {
						adoptedKey := rotationKey{adoptedCred.RefreshToken, adoptedCred.Generation}
						headers["X-Refresh-Token"] = []string{adoptedCred.RefreshToken}
						token = tokenData{}
						if retryErr := request(ctx, chosen, callbackID, call, "POST", "/v2/plugin/auth/token/refresh", headers, []byte("{}"), &token); retryErr == nil && token.valid() {
							stored = adoptedCred
							err = nil
						} else if retryErr != nil {
							if retryDetail, ok := errors.AsType[*upstreamError](retryErr); ok && retryDetail.status == 429 {
								recordRateLimit(adoptedKey, retryDetail.retryAfter)
								recordRateLimit(key, retryDetail.retryAfter)
							}
							err = retryErr
						}
					}
				}
			}
			if err != nil {
				finalDetail, isUpstream := errors.AsType[*upstreamError](err)
				if isUpstream && finalDetail.authReason != "auth_gateway_unavailable" &&
					(finalDetail.status == http.StatusUnauthorized || finalDetail.code == 12153 || finalDetail.authReason == "revoked" || finalDetail.authReason == "invalid_grant") {
					if finalDetail.code == 12153 || finalDetail.authReason == "invalid_grant" || finalDetail.authReason == "revoked" {
						markRevoked()
						if opened, pause := s.sessionDead.recordHit(chosen.id, auth.ID, time.Now()); opened {
							emitHostLog(call, callbackID, "warn", "WorkBuddy 12153 session-dead breaker opened", map[string]any{
								"site":    chosen.id,
								"pause_s": int(pause / time.Second),
							})
						}
					}
					s.probeSessionStatusAsync(auth.ID, chosen, stored, callbackID, call)
				}
			}
		} else if pubErr, ok := errors.AsType[*Error](err); ok {
			if pubErr.Code == "host_http_failed" || pubErr.Code == "invalid_upstream" {
				markUncertain()
			}
		}
		if err != nil {
			return AuthData{}, ModelResponse{}, false, refreshFailure(err)
		}
	}
	delete(account.rateLimitedUntil, key)
	delete(account.uncertain, stored.RefreshToken)
	s.sessionDead.recordSuccessAt(chosen.id, refreshStartedAt)
	if !token.valid() {
		markUncertain()
		return AuthData{}, ModelResponse{}, false, failure("invalid_refresh_response", "WorkBuddy returned invalid renewed credentials", 502)
	}
	if newUID := jwtUID(token.AccessToken); newUID != "" && stored.UID != "" && newUID != stored.UID {
		return AuthData{}, ModelResponse{}, false, failure("refresh_identity_mismatch", "WorkBuddy refresh returned credentials for a different user", 401)
	}
	now := time.Now()
	token.resolveExpiry(now)
	sameExpiredAT := token.AccessToken == stored.AccessToken && !stored.ExpiresAt.IsZero() && !time.UnixMilli(token.ExpiresAt).After(now)
	rtRotated := token.RefreshToken != "" && token.RefreshToken != stored.RefreshToken
	if sameExpiredAT {
		if rtRotated {
			// Persist rotated one-time RT to avoid losing it, but still report error.
			partial := stored
			partial.RefreshToken = token.RefreshToken
			if token.RefreshExpiresAt > 0 {
				rexp := time.UnixMilli(token.RefreshExpiresAt).UTC()
				partial.RefreshExpiresAt = &rexp
			} else {
				partial.RefreshExpiresAt = nil
			}
			saved := false
			if pAuth, pErr := rotatedAuth(auth, partial); pErr == nil {
				if saveErr := hostAuthSaveCredential(call, hostAuthRecord{AuthIndex: "", FileName: auth.FileName, Stored: stored}, pAuth); saveErr == nil {
					saved = true
				}
			}
			if !saved {
				if account.unsaved == nil {
					account.unsaved = make(map[string]struct{})
				}
				account.unsaved[stored.RefreshToken] = struct{}{}
			}
		}
		return AuthData{}, ModelResponse{}, false, failure("refresh_access_expired", "WorkBuddy refresh returned an already-expired access token", 401)
	}
	next := stored
	next.AccessToken = token.AccessToken
	if token.RefreshToken != "" {
		next.RefreshToken = token.RefreshToken
	}
	if token.Domain != "" {
		next.Domain = token.Domain
	}
	if token.TokenType != "" {
		next.TokenType = token.TokenType
	}
	next.ExpiresAt = time.UnixMilli(token.ExpiresAt).UTC()
	if token.RefreshExpiresAt > 0 {
		expiry := time.UnixMilli(token.RefreshExpiresAt).UTC()
		next.RefreshExpiresAt = &expiry
	} else if rtRotated {
		// New RT had no explicit refreshExpiresIn/exp; do not inherit old RT's expiry.
		next.RefreshExpiresAt = nil
	}
	nextAuth, err := rotatedAuth(auth, next)
	if err != nil {
		return AuthData{}, ModelResponse{}, false, err
	}
	// Publish rotated tokens before slow /v3/config model discovery so waiters
	// never stay blocked or accidentally reuse the spent refresh token.
	account.results[key] = &tokenRotation{sourceAccess: stored.AccessToken, next: next, at: time.Now()}
	var resp ModelResponse
	var discErr error
	if captureDiscovery {
		resp, discErr = s.discoverModelsWithoutRenew(ctx, authModelRequest{
			AuthID:         nextAuth.ID,
			AuthProvider:   nextAuth.Provider,
			StorageJSON:    nextAuth.StorageJSON,
			Metadata:       nextAuth.Metadata,
			HostCallbackID: callbackID,
		}, call)
		if resp.AuthUpdate.ID != "" {
			nextAuth = resp.AuthUpdate
		}
	} else {
		nextAuth = s.captureModelSnapshot(ctx, nextAuth, callbackID, call)
	}
	next, _, _, err = credentialFromJSON(nextAuth.StorageJSON)
	if err != nil {
		return AuthData{}, ModelResponse{}, false, err
	}
	account.results[key] = &tokenRotation{sourceAccess: stored.AccessToken, next: next, at: time.Now()}
	if captureDiscovery && discErr != nil {
		return nextAuth, resp, true, discErr
	}
	return nextAuth, resp, captureDiscovery, nil
}

func clampRefreshRateLimitWait(retryAfter string) time.Duration {
	if retryAfter != "" {
		if secs, err := strconv.ParseInt(strings.TrimSpace(retryAfter), 10, 64); err == nil && secs > 0 {
			d := time.Duration(secs) * time.Second
			if d < refreshRateLimitMinWait {
				return refreshRateLimitMinWait
			}
			if d > refreshRateLimitTrustMaxWait {
				return refreshRateLimitMaxWait
			}
			return d
		}
		if when, err := http.ParseTime(retryAfter); err == nil {
			d := time.Until(when)
			if d < refreshRateLimitMinWait {
				return refreshRateLimitMinWait
			}
			if d > refreshRateLimitTrustMaxWait {
				return refreshRateLimitMaxWait
			}
			return d
		}
	}
	return refreshRateLimitMinWait
}

func formatClampedRefreshRetryAfter(retryAfter string) string {
	d := clampRefreshRateLimitWait(retryAfter)
	return strconv.FormatInt(int64(d/time.Second), 10)
}

func (s *Service) tryAdoptRotatedFromHost(auth AuthData, current credential, call func(string, []byte) ([]byte, error)) (AuthData, credential, bool, bool) {
	if call == nil {
		call = s.currentHostCall()
	}
	if call == nil {
		return AuthData{}, credential{}, false, false
	}
	entries, err := hostAuthList(call)
	if err != nil {
		return AuthData{}, credential{}, false, false
	}
	for _, entry := range entries {
		if entry.ID != auth.ID || entry.AuthIndex == "" {
			continue
		}
		rec, err := hostAuthGet(call, entry.AuthIndex)
		if err != nil {
			return AuthData{}, credential{}, false, false
		}
		// Never regress to an older credential written before current.
		if !current.ExpiresAt.IsZero() && !rec.Stored.ExpiresAt.IsZero() && rec.Stored.ExpiresAt.Before(current.ExpiresAt) {
			return AuthData{}, credential{}, false, false
		}
		relogged := current.Generation != "" && rec.Stored.Generation != "" && rec.Stored.Generation != current.Generation
		if relogged {
			return rec.Auth, rec.Stored, true, true
		}
		if rec.Stored.RefreshToken != "" && rec.Stored.RefreshToken != current.RefreshToken {
			return rec.Auth, rec.Stored, false, true
		}
		return AuthData{}, credential{}, false, false
	}
	return AuthData{}, credential{}, false, false
}

func (s *Service) refresh(ctx context.Context, raw []byte, call func(string, []byte) ([]byte, error)) (RefreshResponse, error) {
	var req refreshRequest
	if err := decode(raw, &req); err != nil {
		return RefreshResponse{}, err
	}
	auth, err := checkedAuth(req.AuthID, req.AuthProvider, req.StorageJSON, req.Metadata)
	if err != nil {
		return RefreshResponse{}, err
	}
	next, err := s.renew(ctx, auth, req.HostCallbackID, call)
	if err != nil {
		return RefreshResponse{}, err
	}
	return RefreshResponse{Auth: next, NextRefreshAfter: next.NextRefreshAfter}, nil
}
