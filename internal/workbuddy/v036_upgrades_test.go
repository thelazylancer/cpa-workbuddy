package workbuddy

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func makeTestJWTWithUID(uid string, exp time.Time) string {
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	payloadBytes, _ := json.Marshal(map[string]any{
		"uid": uid,
		"exp": exp.Unix(),
	})
	payload := base64.RawURLEncoding.EncodeToString(payloadBytes)
	return header + "." + payload + ".sig"
}

func TestV036AuthStateOmitsDeviceHeadersWhenHeartbeatDisabled(t *testing.T) {
	for _, hb := range []bool{false, true} {
		t.Run("heartbeat="+map[bool]string{false: "off", true: "on"}[hb], func(t *testing.T) {
			s := New()
			defer s.Close()
			cfg := s.Config()
			cfg.SessionHeartbeatEnabled = hb
			s.cfgMu.Lock()
			s.cfg = cfg
			s.cfgMu.Unlock()

			var gotHeaders map[string][]string
			call := func(method string, raw []byte) ([]byte, error) {
				if method != "host.http.do" {
					return []byte(`{"ok":true,"result":{}}`), nil
				}
				var req hostRequest
				if err := json.Unmarshal(raw, &req); err != nil {
					t.Fatal(err)
				}
				gotHeaders = req.Headers
				body := []byte(`{"code":0,"data":{"state":"st-1","authUrl":"https://www.workbuddy.cn/login"}}`)
				return json.Marshal(map[string]any{"ok": true, "result": map[string]any{"StatusCode": 200, "Headers": map[string][]string{}, "Body": body}})
			}
			_, err := s.start(context.Background(), loginRequest{Provider: "workbuddy", HostCallbackID: "cb"}, call)
			if err != nil {
				t.Fatalf("start failed: %v", err)
			}
			for _, h := range []string{"X-Device-Id", "X-Channel-Device-Id", "X-Device-Name"} {
				present := chatHeader(gotHeaders, h) != ""
				if hb && !present {
					t.Errorf("expected %s to be sent when heartbeat enabled", h)
				}
				if !hb && present {
					t.Errorf("expected %s to be omitted when heartbeat disabled, got %q", h, chatHeader(gotHeaders, h))
				}
			}
		})
	}
}

func TestV036LoginUIDRateLimit(t *testing.T) {
	s := New()
	defer s.Close()
	now := time.Now()
	for i := range loginUIDLimit {
		if !s.allowLoginUID("workbuddy", "uid-1", now.Add(time.Duration(i)*time.Minute)) {
			t.Fatalf("attempt %d should be allowed", i+1)
		}
	}
	if s.allowLoginUID("workbuddy", "uid-1", now.Add(5*time.Minute)) {
		t.Fatal("4th attempt within 30m should be rate limited")
	}
	if !s.allowLoginUID("workbuddy", "uid-2", now.Add(5*time.Minute)) {
		t.Fatal("different UID should not be blocked")
	}
	if !s.allowLoginUID("workbuddy", "uid-1", now.Add(loginUIDWindow+5*time.Minute)) {
		t.Fatal("attempt after 30m window should be allowed")
	}
}

func TestV036SyncUsageCacheReadFields(t *testing.T) {
	// Zero top-level fields updated to match prompt_tokens_details.cached_tokens.
	in := json.RawMessage(`{"prompt_tokens":100,"cached_tokens":0,"cache_read_input_tokens":0,"prompt_tokens_details":{"cached_tokens":4096}}`)
	out, changed := syncUsageCacheReadFields(in)
	if !changed {
		t.Fatal("expected change")
	}
	var got map[string]any
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatal(err)
	}
	if got["cached_tokens"] != float64(4096) || got["cache_read_input_tokens"] != float64(4096) {
		t.Fatalf("unexpected synced usage: %s", out)
	}
	// Do not invent missing top-level fields.
	noTop := json.RawMessage(`{"prompt_tokens":100,"prompt_tokens_details":{"cached_tokens":512}}`)
	out2, changed2 := syncUsageCacheReadFields(noTop)
	if changed2 || string(out2) != string(noTop) {
		t.Fatalf("must not invent missing fields: changed=%v out=%s", changed2, out2)
	}
}

func TestV036ChannelVsContentBlockedVsAmbiguous11128(t *testing.T) {
	// Unquoted legacy 11-128 + channel phrase.
	legacy := []byte(`{"code": 11-128, "msg": "渠道校驗失敗"}`)
	e1 := chatHTTPFailure(http.StatusBadRequest, map[string][]string{"Retry-After": {"60"}}, legacy)
	if e1.Code != "channel_rejected" || !e1.NoRetry || e1.RetryAfter != "" {
		t.Fatalf("expected channel_rejected with NoRetry and empty RetryAfter, got %+v", e1)
	}
	// Content blocked via displayMsg translation map.
	cb := []byte(`{"errCode":11128,"displayMsg":{"en":"Request blocked by security policy"}}`)
	e2 := chatHTTPFailure(http.StatusBadRequest, map[string][]string{"Retry-After": {"30"}}, cb)
	if e2.Code != "content_blocked" || !e2.NoRetry || e2.RetryAfter != "" {
		t.Fatalf("expected content_blocked, got %+v", e2)
	}
	if refused, _ := chatCorrectionSignals(http.StatusBadRequest, cb); refused {
		t.Fatal("content_blocked must not trigger prompt/tool correction")
	}
	if isConfirmedChannelCheck(http.StatusBadRequest, cb) {
		t.Fatal("content_blocked must not trigger intl console fallback")
	}
	// Ambiguous bare 11128.
	amb := []byte(`{"error_code":"11128","msg":"Request blocked. Please send it again"}`)
	e3 := chatHTTPFailure(http.StatusBadRequest, map[string][]string{"Retry-After": {"15"}}, amb)
	if e3.Code != "request_rejected" || !e3.NoRetry || e3.RetryAfter != "" {
		t.Fatalf("expected request_rejected, got %+v", e3)
	}
	// Non-error echoed phrase in requestId must not false-positive.
	reqID := []byte(`{"code":500,"requestId":"illegal api invocation","msg":"internal error"}`)
	e4 := chatHTTPFailure(http.StatusInternalServerError, nil, reqID)
	if e4.Code == "channel_rejected" {
		t.Fatalf("requestId echo must not trigger channel_rejected: %+v", e4)
	}
	// Mid-stream 14003 error frame preserves exact code instead of collapsing to generic 502.
	chunks := []string{
		"data: {\"code\":14003,\"msg\":\"Model capacity saturated\"}\n\n",
	}
	idx := 0
	_, err := consumeChatStream(func() ([]byte, bool, error) {
		if idx >= len(chunks) {
			return nil, true, nil
		}
		p := []byte(chunks[idx])
		idx++
		return p, idx >= len(chunks), nil
	}, "wb/test", nil, func([]byte) error { return nil })
	var wbErr *Error
	if !errors.As(err, &wbErr) || wbErr.UpstreamCode != "14003" || wbErr.HTTPStatus != http.StatusTooManyRequests {
		t.Fatalf("expected mid-stream 14003/429, got %+v (raw=%v)", wbErr, err)
	}
}

func TestV036DeadSessionPhrasesAndWeeklyResetCap(t *testing.T) {
	body := []byte(`{"msg":"Offline user session not found"}`)
	if got := authenticationReason(http.StatusBadRequest, nil, body); got != "invalid_grant" {
		t.Fatalf("expected invalid_grant for dead session phrase, got %q", got)
	}
	now := time.Now()
	threeDays := now.Add(72 * time.Hour)
	resetStr := retryAfterUntil(threeDays, now)
	if resetStr == "" {
		t.Fatal("expected 72h resetAt to be preserved under 7d cap")
	}
	eightDays := now.Add(8 * 24 * time.Hour)
	if retryAfterUntil(eightDays, now) != "" {
		t.Fatal("expected >7d resetAt to be rejected")
	}
	s := New()
	defer s.Close()
	wbErr := &Error{
		Code:         "transient_rate_limit",
		HTTPStatus:   http.StatusTooManyRequests,
		UpstreamCode: "6004",
		modelResetAt: threeDays.UTC(),
	}
	s.recordModelCooldown("acct-6004", "wb/glm", wbErr)
	cds := s.modelCooldownsFor("acct-6004")
	if len(cds) != 1 || cds[0].Reason != "6004" {
		t.Fatalf("expected 72h 6004 cooldown to be recorded, got %+v", cds)
	}
}

func TestV036RefreshUIDMismatchRevokedBlockAndDetachedCancel(t *testing.T) {
	s := New()
	defer s.Close()
	exp := time.Now().Add(time.Hour).UTC()
	stored := credential{
		Provider:       provider,
		Type:           provider,
		CredentialType: "browser",
		Version:        credentialVersion,
		Site:           "workbuddy",
		Domain:         "copilot.tencent.com",
		UID:            "uid-orig",
		AccessToken:    makeTestJWTWithUID("uid-orig", exp),
		RefreshToken:   "rt-orig",
		ExpiresAt:      exp,
		Generation:     "gen-1",
	}
	auth, err := authFromCredential(stored, nil)
	if err != nil {
		t.Fatal(err)
	}

	// 1. UID mismatch rejected without adopting token.
	mismatchCall := func(method string, raw []byte) ([]byte, error) {
		if method == "host.http.do" {
			tok := makeTestJWTWithUID("uid-other", time.Now().Add(2*time.Hour))
			body, _ := json.Marshal(map[string]any{"code": 0, "data": map[string]any{
				"accessToken": tok, "refreshToken": "rt-other", "expiresIn": 7200,
			}})
			return json.Marshal(map[string]any{"ok": true, "result": map[string]any{"StatusCode": 200, "Headers": map[string][]string{}, "Body": body}})
		}
		return []byte(`{"ok":true,"result":{}}`), nil
	}
	_, err = s.renew(context.Background(), auth, "cb", mismatchCall)
	var wbErr *Error
	if !errors.As(err, &wbErr) || wbErr.Code != "refresh_identity_mismatch" {
		t.Fatalf("expected refresh_identity_mismatch, got %v", err)
	}

	// 2. Caller cancellation marks RT uncertain.
	started := make(chan struct{})
	release := make(chan struct{})
	cancelCall := func(method string, raw []byte) ([]byte, error) {
		if method == "host.http.do" {
			var req hostRequest
			_ = json.Unmarshal(raw, &req)
			if strings.Contains(req.URL, "/token/refresh") {
				close(started)
				<-release
				return nil, errors.New("boom")
			}
		}
		return []byte(`{"ok":true,"result":{}}`), nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		_, e := s.renew(ctx, auth, "cb", cancelCall)
		errCh <- e
	}()
	<-started
	cancel()
	gotErr := <-errCh
	close(release)
	if !errors.As(gotErr, &wbErr) || wbErr.Code != "request_cancelled" {
		t.Fatalf("expected request_cancelled, got %v", gotErr)
	}
	// Follow-up refresh with same RT must be refused as refresh_uncertain without hitting upstream.
	var secondCalls atomic.Int32
	_, err = s.renew(context.Background(), auth, "cb", func(method string, raw []byte) ([]byte, error) {
		if method == "host.http.do" {
			secondCalls.Add(1)
		}
		return []byte(`{"ok":true,"result":{"items":[]}}`), nil
	})
	if !errors.As(err, &wbErr) || wbErr.Code != "refresh_uncertain" || secondCalls.Load() != 0 {
		t.Fatalf("expected refresh_uncertain with 0 upstream calls, got err=%v calls=%d", err, secondCalls.Load())
	}

	// 3. Confirmed 12153 permanently blocks that RT.
	stored2 := stored
	stored2.UID = "uid-revoked"
	stored2.RefreshToken = "rt-revoked"
	auth2, _ := authFromCredential(stored2, nil)
	var revCalls atomic.Int32
	revCall := func(method string, raw []byte) ([]byte, error) {
		if method == "host.http.do" {
			var req hostRequest
			_ = json.Unmarshal(raw, &req)
			if strings.Contains(req.URL, "/token/refresh") {
				revCalls.Add(1)
			}
			body := []byte(`{"code":12153,"msg":"session revoked"}`)
			return json.Marshal(map[string]any{"ok": true, "result": map[string]any{"StatusCode": 401, "Headers": map[string][]string{}, "Body": body}})
		}
		return []byte(`{"ok":true,"result":{"items":[]}}`), nil
	}
	_, _ = s.renew(context.Background(), auth2, "cb", revCall)
	before := revCalls.Load()
	_, err = s.renew(context.Background(), auth2, "cb", revCall)
	if !errors.As(err, &wbErr) || wbErr.Code != "invalid_grant" || revCalls.Load() != before {
		t.Fatalf("expected permanent invalid_grant block without upstream call, got err=%v before=%d after=%d", err, before, revCalls.Load())
	}
}

func TestV036SessionDeadGateStaleClearGuard(t *testing.T) {
	g := newSessionDeadGate()
	t0 := time.Now()
	tOpen := t0.Add(10 * time.Second)
	g.recordHit("workbuddy", "a1", t0)
	if opened, _ := g.recordHit("workbuddy", "a2", tOpen); !opened {
		t.Fatal("expected breaker to open")
	}
	// Stale in-flight request started before tOpen must NOT clear breaker.
	g.recordSuccessAt("workbuddy", t0)
	if err := g.check("workbuddy", tOpen.Add(5*time.Second)); err == nil {
		t.Fatal("stale request must not clear newer breaker")
	}
	// Fresh request started after tOpen clears breaker.
	g.recordSuccessAt("workbuddy", tOpen.Add(time.Second))
	if err := g.check("workbuddy", tOpen.Add(5*time.Second)); err != nil {
		t.Fatalf("fresh success must clear breaker: %v", err)
	}
}

func TestV036BillingModelExclusiveAndCheckinSecurityBlock(t *testing.T) {
	now := time.Now()
	sum := resourceSummaryDTO{
		IsPaidUser:     true,
		ProTrialStatus: json.RawMessage(`1`),
		CreditGroups: []creditGroupDTO{
			{Kind: "addon", CycleTotalCapacity: 50, CycleRemainCapacity: 50},
			{Kind: "addon", CycleTotalCapacity: 50, CycleRemainCapacity: 50}, // duplicate kind ignored
			{Kind: "model_exclusive", CycleTotalCapacity: 25, CycleRemainCapacity: 25},
		},
	}
	rec := hostAuthRecord{Site: site{id: "workbuddy"}}
	snap := buildPersonalQuotaSnapshot(rec, sum, nil, now)
	if snap.Remaining != 50 {
		t.Fatalf("expected general Remaining=50 (excluding duplicate and model_exclusive), got %v", snap.Remaining)
	}
	if snap.ModelExclusiveRemain != 25 {
		t.Fatalf("expected ModelExclusiveRemain=25, got %v", snap.ModelExclusiveRemain)
	}
	if !isCheckinSecurityBlocked("Blocked for security reasons") || !isCheckinSecurityBlocked("请完成安全验证") {
		t.Fatal("expected security block phrases to match")
	}
}

func TestV036ThinkTagSplitterEchoStripAndErrorFinishReason(t *testing.T) {
	var sp thinkTagSplitter
	c1, r1 := sp.feed("hi <thi")
	c2, r2 := sp.feed("nk>secret plan</think> world")
	ct, rt := sp.flush()
	if c1+c2+ct != "hi  world" || r1+r2+rt != "secret plan" {
		t.Fatalf("unexpected split: content=%q reasoning=%q", c1+c2+ct, r1+r2+rt)
	}
	echoed := stripReasoningEcho("this is a long reasoning trace", "this is a long reasoning trace\n\nfinal answer")
	if echoed != "final answer" {
		t.Fatalf("expected echo stripped, got %q", echoed)
	}
	// SSE finish_reason:"error" must fail instead of returning [DONE].
	frames := []string{
		"data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"partial\"},\"finish_reason\":\"error\"}]}\n\n",
		"data: [DONE]\n\n",
	}
	idx := 0
	_, err := consumeChatStream(func() ([]byte, bool, error) {
		if idx >= len(frames) {
			return nil, true, nil
		}
		p := []byte(frames[idx])
		idx++
		return p, idx >= len(frames), nil
	}, "wb/test", nil, func([]byte) error { return nil })
	var wbErr *Error
	if !errors.As(err, &wbErr) || wbErr.Code != "upstream_stream_error" {
		t.Fatalf("expected upstream_stream_error on finish_reason=error, got %v", err)
	}
}
