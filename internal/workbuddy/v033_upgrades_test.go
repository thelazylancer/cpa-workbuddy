package workbuddy

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestV033AuthGatewayUnavailableAndBearerPriority(t *testing.T) {
	// Leading HTML comments + <!doctype html> on 401 and 403 must be detected.
	html := []byte("  <!-- proxy banner -->\n<!-- second -->\n<!DOCTYPE html><html><body>Bad Gateway</body></html>")
	if !isAuthGatewayUnavailable(http.StatusUnauthorized, nil, html) {
		t.Fatal("expected 401 HTML document with leading comments to be detected")
	}
	if !isAuthGatewayUnavailable(http.StatusForbidden, nil, html) {
		t.Fatal("expected 403 HTML document with leading comments to be detected")
	}
	// Explicit WWW-Authenticate Bearer error header takes precedence over HTML.
	if isAuthGatewayUnavailable(http.StatusUnauthorized, map[string][]string{
		"WWW-Authenticate": {`Bearer realm="wb", error="invalid_token"`},
	}, html) {
		t.Fatal("explicit WWW-Authenticate invalid_token must beat HTML gateway detection")
	}
	if got := authenticationReason(http.StatusUnauthorized, map[string][]string{
		"WWW-Authenticate": {`Bearer error="token_revoked"`},
	}, html); got != "revoked" {
		t.Fatalf("expected revoked from Bearer error header, got %q", got)
	}
	// refreshFailure maps auth_gateway_unavailable to 503, not 401.
	pub := refreshFailure(&upstreamError{status: http.StatusUnauthorized, authReason: "auth_gateway_unavailable"})
	var wbErr *Error
	if !errors.As(pub, &wbErr) || wbErr.HTTPStatus != http.StatusServiceUnavailable || wbErr.Code != "auth_gateway_unavailable" {
		t.Fatalf("expected 503 auth_gateway_unavailable, got %+v", pub)
	}
	// billing isAPIUnauthorized returns false on gateway outage.
	gwErr := &apiCallError{status: http.StatusUnauthorized, unreadable: true, gatewayUnavailable: true}
	if isAPIUnauthorized(gwErr) {
		t.Fatal("gatewayUnavailable error must not trigger unauthorized refresh")
	}
	if pe, ok := toPublicError(gwErr).(*Error); !ok || pe.HTTPStatus != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 from toPublicError on gatewayUnavailable, got %+v", toPublicError(gwErr))
	}
}

func TestV033RefreshThrottleCacheControlAgeAndUnsaved(t *testing.T) {
	// detectRefreshThrottle catches nested 6020 / 429 and body retry_after.
	throttled, code, retry := detectRefreshThrottle(http.StatusOK, nil, []byte(`{"data":{"error_code":"6020","retry_policy":{"retry_after":420}}}`))
	if !throttled || code != 6020 || retry != "420" {
		t.Fatalf("unexpected detectRefreshThrottle result: %v %d %q", throttled, code, retry)
	}
	// clampRefreshRateLimitWait trusts up to 24h, falls back to 6h when >24h, min 300s.
	if got := clampRefreshRateLimitWait("60"); got != 300*time.Second {
		t.Fatalf("min clamp failed: %v", got)
	}
	if got := clampRefreshRateLimitWait("36000"); got != 10*time.Hour {
		t.Fatalf("10h should be trusted, got %v", got)
	}
	if got := clampRefreshRateLimitWait("90000"); got != 6*time.Hour {
		t.Fatalf(">24h should fall back to 6h, got %v", got)
	}

	// Age header on refresh response must be rejected.
	siteCN, _ := selectSite("workbuddy")
	var sawNoCache bool
	err := request(context.Background(), siteCN, "cb", func(method string, raw []byte) ([]byte, error) {
		var req hostRequest
		_ = json.Unmarshal(raw, &req)
		if strings.Contains(chatHeader(req.Headers, "Cache-Control"), "no-store") {
			sawNoCache = true
		}
		return json.Marshal(map[string]any{
			"ok": true,
			"result": map[string]any{
				"StatusCode": 200,
				"Headers":    map[string][]string{"Age": {"12"}},
				"Body":       []byte(`{"code":0,"data":{"accessToken":"a","expiresIn":3600}}`),
			},
		})
	}, "POST", "/v2/plugin/auth/token/refresh", nil, []byte("{}"), &tokenData{})
	if !sawNoCache {
		t.Fatal("refresh request must send Cache-Control: no-store, no-cache")
	}
	if e, ok := err.(*Error); !ok || e.Code != "refresh_cached_response" {
		t.Fatalf("expected refresh_cached_response, got %+v", err)
	}

	// 429 without Retry-After must still record in-memory backoff keyed by (RT, generation).
	s := New()
	defer s.Close()
	auth := makeTestCred(t, "workbuddy", "u-rl", "")
	var calls atomic.Int32
	call := func(method string, raw []byte) ([]byte, error) {
		if method == "host.http.do" {
			calls.Add(1)
			return json.Marshal(map[string]any{
				"ok": true,
				"result": map[string]any{
					"StatusCode": 429,
					"Headers":    map[string][]string{},
					"Body":       []byte(`{"code":429}`),
				},
			})
		}
		return []byte(`{"ok":true,"result":{}}`), nil
	}
	if _, err := s.renew(context.Background(), auth, "cb", call); err == nil {
		t.Fatal("expected 429 error")
	}
	if _, err := s.renew(context.Background(), auth, "cb", call); err == nil {
		t.Fatal("expected cached backoff 429 error")
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("expected 429 without Retry-After to back off and only call upstream once, got %d", got)
	}
	// A different session generation should NOT inherit the old session's backoff.
	stored, _, _, _ := credentialFromJSON(auth.StorageJSON)
	stored.Generation = "gen-new"
	stored.RefreshToken = "rt-new"
	authNew, err := authFromCredential(stored, auth.Metadata)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = s.renew(context.Background(), authNew, "cb", call)
	if got := calls.Load(); got != 2 {
		t.Fatalf("new generation must bypass old backoff, calls=%d", got)
	}
}

func TestV033RefreshUnsavedRotationBlocked(t *testing.T) {
	s := New()
	defer s.Close()
	auth := makeTestCred(t, "workbuddy", "u-unsaved", "")
	stored, _, _, _ := credentialFromJSON(auth.StorageJSON)
	// Make current AT appear expired so sameExpiredAT triggers.
	stored.ExpiresAt = time.Now().Add(-time.Hour).UTC()
	auth, err := authFromCredential(stored, auth.Metadata)
	if err != nil {
		t.Fatal(err)
	}
	var refreshCalls atomic.Int32
	call := func(method string, raw []byte) ([]byte, error) {
		switch method {
		case "host.http.do":
			refreshCalls.Add(1)
			body, _ := json.Marshal(map[string]any{
				"code": 0,
				"data": map[string]any{
					"accessToken":  stored.AccessToken,
					"refreshToken": "rt-rotated-lost",
					"expiresIn":    0,
					"expiresAt":    stored.ExpiresAt.UnixMilli(),
				},
			})
			return json.Marshal(map[string]any{
				"ok":     true,
				"result": map[string]any{"StatusCode": 200, "Headers": map[string][]string{}, "Body": body},
			})
		default:
			return json.Marshal(map[string]any{"ok": false, "error": "disk full"})
		}
	}
	if _, err := s.renew(context.Background(), auth, "cb", call); err == nil {
		t.Fatal("expected refresh_access_expired")
	}
	_, err2 := s.renew(context.Background(), auth, "cb", call)
	if e, ok := err2.(*Error); !ok || e.Code != "refresh_rotation_unsaved" {
		t.Fatalf("expected refresh_rotation_unsaved on replay, got %+v", err2)
	}
	if refreshCalls.Load() != 1 {
		t.Fatalf("must not replay unsaved RT, calls=%d", refreshCalls.Load())
	}
}

func TestV033MonotonicCooldownAndChatErrorRefinements(t *testing.T) {
	s := New()
	defer s.Close()
	now := time.Now()
	late := now.Add(10 * time.Minute)
	early := now.Add(2 * time.Minute)
	s.recordModelCooldown("a1", "m1", &Error{Code: "transient_rate_limit", HTTPStatus: 429, modelResetAt: late})
	s.recordModelCooldown("a1", "m1", &Error{Code: "transient_rate_limit", HTTPStatus: 429, modelResetAt: early})
	got := s.modelCooldownsFor("a1")
	if len(got) != 1 || got[0].ResetAt.Before(late.Add(-time.Second)) {
		t.Fatalf("cooldown was shortened by out-of-order receipt: %+v", got)
	}

	// 11140 rate-limit-only message must NOT be treated as 24h account restriction.
	eRL := chatHTTPFailure(http.StatusTooManyRequests, nil, []byte(`{"error":{"code":11140,"message":"rate limit exceeded, too many requests"}}`))
	if eRL.Code != "transient_rate_limit" || eRL.CredentialScoped {
		t.Fatalf("expected transient_rate_limit for 11140 rate-limit text, got %+v", eRL)
	}
	// 11140 restriction message stays credentialScoped account_restricted.
	eAR := chatHTTPFailure(http.StatusForbidden, nil, []byte(`{"error":{"code":11140,"message":"account has been restricted due to unusual activity"}}`))
	if eAR.Code != "account_restricted" || !eAR.CredentialScoped {
		t.Fatalf("expected account_restricted for 11140 restriction text, got %+v", eAR)
	}
	// 6020 wrapped in non-429 status is still classified as upstream_queue_waiting (429).
	eQ := chatHTTPFailure(http.StatusServiceUnavailable, nil, []byte(`{"error":{"code":6020,"message":"queue"}}`))
	if eQ.Code != "upstream_queue_waiting" || eQ.HTTPStatus != http.StatusTooManyRequests {
		t.Fatalf("expected upstream_queue_waiting 429 for non-429 6020, got %+v", eQ)
	}
	// body retry_policy.retry_after populates RetryAfter when header is absent.
	eBody := chatHTTPFailure(http.StatusTooManyRequests, nil, []byte(`{"retry_policy":{"retry":false,"retry_after":120},"error":{"code":14003}}`))
	if eBody.RetryAfter != "120" || !eBody.NoRetry {
		t.Fatalf("expected RetryAfter=120 and NoRetry=true, got %+v", eBody)
	}
}

func TestV033StrictJSONKeysAndTransferValidation(t *testing.T) {
	dup := []byte(`{"access_token":"a","ACCESS_TOKEN":"b","uid":"u1"}`)
	if err := validateStrictJSONKeys(dup); err == nil {
		t.Fatal("expected case-variant duplicate key error")
	}
	conflict := []byte(`{"access_token":"a","accessToken":"b"}`)
	if err := validateStrictJSONKeys(conflict); err == nil {
		t.Fatal("expected conflicting alias error")
	}
	sameMirror := []byte(`{"access_token":"a","accessToken":"a","uid":"u1","user_id":"u1"}`)
	if err := validateStrictJSONKeys(sameMirror); err != nil {
		t.Fatalf("identical mirrored aliases should be accepted, got %v", err)
	}
	// transfer file keeps good record and marks bad duplicate-key record as problem.
	file := []byte(`{"accounts":[
		{"access_token":"ok","uid":"u1","domain":"www.workbuddy.ai"},
		{"access_token":"x","accessToken":"y","uid":"u2","domain":"www.workbuddy.ai"}
	]}`)
	recs, err := parseTransferFile(file)
	if err != nil {
		t.Fatalf("parseTransferFile failed: %v", err)
	}
	if len(recs) != 2 || recs[0].problem != "" || recs[1].problem == "" {
		t.Fatalf("unexpected transfer records: %+v", recs)
	}
}

func TestV033BillingSingleFlightAndInvalidate(t *testing.T) {
	s := New()
	defer s.Close()
	auth := makeTestCred(t, "workbuddy-ai", "u-sf", "")
	var calls atomic.Int32
	gate := make(chan struct{})
	call := func(method string, raw []byte) ([]byte, error) {
		if method == "host.http.do" {
			if calls.Add(1) == 1 {
				<-gate
			}
			body := []byte(`{"code":0,"data":{"ResourcePackages":[]}}`)
			return json.Marshal(map[string]any{
				"ok":     true,
				"result": map[string]any{"StatusCode": 200, "Headers": map[string][]string{}, "Body": body},
			})
		}
		return []byte(`{"ok":true,"result":{}}`), nil
	}
	var wg sync.WaitGroup
	errs := make(chan error, 4)
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := s.FetchAccountQuota(context.Background(), "cb", call, "", auth.StorageJSON)
			errs <- err
		}()
	}
	time.Sleep(30 * time.Millisecond)
	close(gate)
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("FetchAccountQuota failed: %v", err)
		}
	}
	// Single-flight ensures concurrent callers share the first upstream call sequence
	// instead of 4x duplicate bursts (at most 1 summary/credit fetch batch).
	if calls.Load() >= 8 {
		t.Fatalf("expected coalesced concurrent quota fetches, got %d HTTP calls", calls.Load())
	}
	s.cacheQuota(auth.ID, QuotaSnapshot{Remaining: 99})
	s.invalidateBillingCache(auth.ID)
	if snap := s.cachedBilling(auth.ID); snap.Quota != nil {
		t.Fatal("invalidateBillingCache must clear cached quota")
	}
}
