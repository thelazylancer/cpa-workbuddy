package workbuddy

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"testing"
	"time"
)

func TestV035BillingAgeAnd401ThrottleAndStatusGuards(t *testing.T) {
	auth := makeTestCred(t, "workbuddy-ai", "u-bill", "")
	stored, _, _, _ := credentialFromJSON(auth.StorageJSON)
	chosen, _ := credentialSite(stored)
	rec := hostAuthRecord{Auth: auth, Stored: stored, Site: chosen}

	// Age > 0 must be rejected as cached API response.
	_, err := callWorkBuddyAPI(context.Background(), rec, "cb", func(string, []byte) ([]byte, error) {
		return json.Marshal(map[string]any{
			"ok":     true,
			"result": map[string]any{"StatusCode": 200, "Headers": map[string][]string{"Age": {"5"}}, "Body": []byte(`{"code":0,"data":{}}`)},
		})
	}, http.MethodPost, resourceSummaryPath, []byte("{}"), nil)
	if err == nil || isAPIUnauthorized(err) {
		t.Fatalf("expected non-unauthorized cached API error, got %v", err)
	}

	// HTTP 401 carrying 6020 must classify as 429 rate limit, NOT invalidToken.
	_, err = callWorkBuddyAPI(context.Background(), rec, "cb", func(string, []byte) ([]byte, error) {
		return json.Marshal(map[string]any{
			"ok":     true,
			"result": map[string]any{"StatusCode": 401, "Headers": map[string][]string{"Retry-After": {"120"}}, "Body": []byte(`{"code":6020,"msg":"queue"}`)},
		})
	}, http.MethodPost, resourceSummaryPath, []byte("{}"), nil)
	apiErr, ok := err.(*apiCallError)
	if !ok || apiErr.status != http.StatusTooManyRequests || apiErr.code != 6020 || apiErr.retryAfter != "120" || isAPIUnauthorized(err) {
		t.Fatalf("expected 429/6020 rate-limit error, got %#v", err)
	}

	// 404 / 405 / 408 must never trigger authenticationReason.
	for _, st := range []int{http.StatusNotFound, http.StatusMethodNotAllowed, http.StatusRequestTimeout} {
		if r := authenticationReason(st, map[string][]string{"WWW-Authenticate": {`Bearer error="invalid_token"`}}, []byte(`{"code":12153,"error":"invalid_grant"}`)); r != "" {
			t.Fatalf("status %d must ignore auth reason, got %q", st, r)
		}
	}

	// refreshFailure must prioritize 408 timeout over stale 12153 / invalid_grant.
	rf := refreshFailure(&upstreamError{status: http.StatusRequestTimeout, code: 12153, authReason: "invalid_grant"})
	var wbErr *Error
	if !errors.As(rf, &wbErr) || wbErr.Code != "refresh_timeout" || wbErr.HTTPStatus != http.StatusGatewayTimeout {
		t.Fatalf("expected refresh_timeout 504, got %+v", rf)
	}
}

func TestV035FirstEventHeadersAndMixedChunkAndCode429(t *testing.T) {
	var errOut *Error
	// Mixed frame with choices + code must NOT trigger stream error.
	if isEffectiveSSEEventWithHeaders([]byte(`{"code":14003,"choices":[{"delta":{"content":"hi"}}]}`), false, nil, &errOut) == false || errOut != nil {
		t.Fatalf("mixed choices frame must be accepted, err=%v", errOut)
	}
	// Pure error code 429 must map to 429 and preserve Retry-After from HTTP headers.
	err429 := classifyStreamErrorPayloadWithHeaders([]byte(`{"code":429,"msg":"throttled"}`), map[string][]string{"Retry-After": {"45"}})
	if err429.HTTPStatus != http.StatusTooManyRequests || err429.RetryAfter != "45" {
		t.Fatalf("expected 429 with Retry-After=45, got %+v", err429)
	}
	// 6020 in stream must also map to 429.
	err6020 := classifyStreamErrorPayloadWithHeaders([]byte(`{"code":6020,"msg":"queue"}`), nil)
	if err6020.HTTPStatus != http.StatusTooManyRequests || err6020.UpstreamCode != "6020" {
		t.Fatalf("expected 429/6020, got %+v", err6020)
	}
}

func TestV035RateExceededAndRetryAfterMsAndPackageExpiry(t *testing.T) {
	// 11140 with "rate exceeded" must be transient_rate_limit, not account_restricted.
	e := chatHTTPFailure(http.StatusTooManyRequests, nil, []byte(`{"error":{"code":11140,"message":"request rate has been exceeded"}}`))
	if e.Code != "transient_rate_limit" || e.CredentialScoped {
		t.Fatalf("expected transient_rate_limit for rate exceeded, got %+v", e)
	}
	// Retry-After-Ms rounds up to seconds.
	eMs := chatHTTPFailure(http.StatusTooManyRequests, map[string][]string{"Retry-After-Ms": {"1501"}}, []byte(`{"code":14003}`))
	if eMs.RetryAfter != "2" {
		t.Fatalf("expected RetryAfter=2 from Retry-After-Ms=1501, got %q", eMs.RetryAfter)
	}
	// Over-24h header falls back to body retry_policy.retry_after.
	eFB := chatHTTPFailure(http.StatusTooManyRequests, map[string][]string{"Retry-After": {"999999"}}, []byte(`{"retry_policy":{"retry_after":90},"code":14003}`))
	if eFB.RetryAfter != "90" {
		t.Fatalf("expected body retry_after=90 fallback when header >24h, got %q", eFB.RetryAfter)
	}
	// packageEndTime returns min(CycleEndTime, DeductionEndTime/ExpiredTime) and supports numeric strings.
	cycleEarlier := time.Date(2026, 12, 31, 23, 59, 59, 0, beijingLocation)
	resLater := time.Date(2027, 6, 30, 23, 59, 59, 0, beijingLocation)
	got := packageEndTime(resourcePackageDTO{
		ExpiredTime:  json.RawMessage(`"` + resLater.Format("2006-01-02 15:04:05") + `"`),
		CycleEndTime: json.RawMessage(`"` + cycleEarlier.Format("2006-01-02 15:04:05") + `"`),
	})
	if !got.Equal(cycleEarlier) {
		t.Fatalf("expected earlier CycleEndTime %v, got %v", cycleEarlier, got)
	}
	// Placeholder "0" is skipped; numeric ms timestamp is parsed.
	tsMs := resLater.UnixMilli()
	got2 := packageEndTime(resourcePackageDTO{
		DeductionEndTime: json.RawMessage(`"0"`),
		ExpiredTime:      json.RawMessage(`"` + "0" + `"`),
		CycleEndTime:     json.RawMessage(json.Number("0").String()),
	})
	if !got2.IsZero() {
		t.Fatalf("placeholder 0 timestamps must yield zero time, got %v", got2)
	}
	got3, ok := parseFlexiblePackageTime(json.RawMessage(`"` + resLater.UTC().Format(time.RFC3339) + `"`))
	if !ok || !got3.Equal(resLater.UTC()) {
		t.Fatalf("RFC3339 failed: %v %v", got3, ok)
	}
	rawMs, _ := json.Marshal(tsMs)
	got4, ok := parseFlexiblePackageTime(rawMs)
	if !ok || got4.UnixMilli() != tsMs {
		t.Fatalf("epoch ms failed: %v %v", got4, ok)
	}
	if parseFlexInt(json.RawMessage(`"42"`)) != 42 || parseFlexInt(json.RawMessage(`7`)) != 7 {
		t.Fatal("parseFlexInt failed")
	}
}
