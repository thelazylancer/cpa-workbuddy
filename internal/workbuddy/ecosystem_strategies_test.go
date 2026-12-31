package workbuddy

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func makeTestCred(t *testing.T, siteID, uid, enterpriseID string) AuthData {
	t.Helper()
	chosen, ok := selectSite(siteID)
	if !ok {
		t.Fatalf("bad site %s", siteID)
	}
	stored := credential{
		Provider:       provider,
		Type:           provider,
		CredentialType: "browser",
		Version:        credentialVersion,
		Site:           siteID,
		UID:            uid,
		EnterpriseID:   enterpriseID,
		DisplayName:    "test-" + uid,
		AccessToken:    "tok-" + uid,
		RefreshToken:   "rt-" + uid,
		Domain:         chosen.endpoint[len("https://"):],
		TokenType:      "Bearer",
		ExpiresAt:      time.Now().Add(2 * time.Hour).UTC(),
		Generation:     "gen-" + uid,
	}
	auth, err := authFromCredential(stored, nil)
	if err != nil {
		t.Fatal(err)
	}
	return auth
}

func makeRawJSONReply(status int, headers map[string][]string, body string) ([]byte, error) {
	return json.Marshal(map[string]any{
		"ok": true,
		"result": map[string]any{
			"StatusCode": status,
			"Headers":    headers,
			"Body":       []byte(body),
		},
	})
}

func gunzipOrRaw(body []byte, encoding string) []byte {
	if !strings.EqualFold(encoding, "gzip") {
		return body
	}
	gr, err := gzip.NewReader(bytes.NewReader(body))
	if err != nil {
		return body
	}
	defer gr.Close()
	out, err := io.ReadAll(gr)
	if err != nil {
		return body
	}
	return out
}

func simpleStreamHost(t *testing.T, handler func(req hostRequest) (int, map[string][]string, string)) func(string, []byte) ([]byte, error) {
	t.Helper()
	var nextBody []byte
	var readDone bool
	return func(method string, raw []byte) ([]byte, error) {
		switch method {
		case "host.http.do_stream":
			var req hostRequest
			if err := json.Unmarshal(raw, &req); err != nil {
				return nil, err
			}
			status, headers, body := handler(req)
			nextBody = []byte(body)
			readDone = false
			return json.Marshal(map[string]any{
				"ok": true,
				"result": map[string]any{
					"status_code": status,
					"headers":     headers,
					"stream_id":   "s1",
				},
			})
		case "host.http.stream_read":
			if readDone {
				return []byte(`{"ok":true,"result":{"done":true}}`), nil
			}
			readDone = true
			return json.Marshal(map[string]any{
				"ok": true,
				"result": map[string]any{
					"payload": nextBody,
					"done":    true,
				},
			})
		case "host.http.stream_close", "host.log":
			return []byte(`{"ok":true,"result":{}}`), nil
		default:
			return nil, errors.New("unexpected method: " + method)
		}
	}
}

func TestCNLinuxCLIProfileAndDeviceTokenResolution(t *testing.T) {
	s := New()
	defer s.Close()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "u1.token"), []byte("v3:tok-u1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "u2.token"), []byte("v3:tok-u2\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Desktop mode with per-UID dir: must load u1's token and NEVER leak u2's to u3.
	if err := s.Reconfigure([]byte("cn_outbound_profile: desktop\ndevice_token_path: " + dir + "\n")); err != nil {
		t.Fatal(err)
	}
	if got := s.resolveDeviceToken("u1"); got != "v3:tok-u1" {
		t.Fatalf("u1 token = %q", got)
	}
	if got := s.resolveDeviceToken("u3"); got != "" {
		t.Fatalf("u3 leaked token = %q", got)
	}

	// Default empty cn_outbound_profile uses desktop identity matching login/heartbeat.
	defaultSvc := New()
	defer defaultSvc.Close()
	if got := defaultSvc.effectiveCNOutboundProfile(); got != CNOutboundProfileDesktop {
		t.Fatalf("default effectiveCNOutboundProfile = %q, want %q", got, CNOutboundProfileDesktop)
	}
	defaultAuth := makeTestCred(t, "workbuddy", "u-default", "")
	defaultPrep, err := defaultSvc.prepareChat(executorRequest{
		AuthID: defaultAuth.ID, AuthProvider: provider, Model: "wb/glm-5.3",
		Format: "openai", SourceFormat: "openai",
		StorageJSON: defaultAuth.StorageJSON,
		Payload:     []byte(`{"messages":[{"role":"user","content":"hi"}]}`),
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if defaultPrep.request.Headers["X-Client-Platform"][0] != "macos" || defaultPrep.request.Headers["X-Client-Product"][0] != "WorkBuddy" {
		t.Fatalf("unexpected default CN headers: %+v", defaultPrep.request.Headers)
	}

	// CN Linux CLI 2.192.0 mode: strips X-Parent-Request-ID and forwards explicit X-Device-Token.
	if err := s.Reconfigure([]byte("cn_outbound_profile: linux_cli\ndevice_token: v3:static-cli-token\n")); err != nil {
		t.Fatal(err)
	}
	auth := makeTestCred(t, "workbuddy", "u1", "")
	prep, err := s.prepareChat(executorRequest{
		AuthID: auth.ID, AuthProvider: provider, Model: "wb/glm-5.3",
		Format: "openai", SourceFormat: "openai",
		StorageJSON: auth.StorageJSON,
		Headers:     map[string][]string{"X-Parent-Request-ID": {"bad"}, "Origin": {"https://evil.example"}},
		Payload:     []byte(`{"messages":[{"role":"user","content":"hi"}]}`),
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	h := prep.request.Headers
	if got := h["User-Agent"][0]; got != "CLI/2.192.0 CodeBuddy/2.192.0" {
		t.Fatalf("User-Agent = %q", got)
	}
	if h["X-Client-Platform"][0] != "linux" || h["X-Stainless-OS"][0] != "Linux" || h["X-Private-Data"][0] != "false" {
		t.Fatalf("unexpected linux_cli headers: %+v", h)
	}
	if got := h["X-Device-Token"]; len(got) != 1 || got[0] != "v3:static-cli-token" {
		t.Fatalf("linux_cli with explicit token should forward X-Device-Token, got %v", got)
	}
	if _, exists := h["X-Parent-Request-ID"]; exists {
		t.Fatal("X-Parent-Request-ID must be stripped")
	}
	if h["X-Root-Request-ID"][0] != h["X-Conversation-Request-ID"][0] {
		t.Fatal("X-Root-Request-ID must match X-Conversation-Request-ID")
	}
	if h["X-Trace-ID"][0] == "" || h["traceparent"][0] == "" || h["b3"][0] == "" {
		t.Fatal("trace headers missing")
	}
	bodyBytes := gunzipOrRaw(prep.request.Body, chatHeader(h, "Content-Encoding"))
	if !strings.Contains(string(bodyBytes), `"prompt_cache_key":"wb:`) {
		t.Fatalf("prompt_cache_key missing: %s", bodyBytes)
	}
}

func TestRestrictionWaveAntiChainBanAndBreaker(t *testing.T) {
	s := New()
	defer s.Close()
	payload := []byte(`{"messages":[{"role":"user","content":"trigger pattern"}]}`)
	reqA := executorRequest{AuthID: "acct-a", AuthProvider: provider, Model: "wb/glm-5.3", StorageJSON: makeTestCred(t, "workbuddy", "a", "").StorageJSON, Payload: payload}
	reqB := executorRequest{AuthID: "acct-b", AuthProvider: provider, Model: "wb/glm-5.3", StorageJSON: makeTestCred(t, "workbuddy", "b", "").StorageJSON, Payload: payload}

	siteID, sig := s.restrictionKeyForRequest(reqA)
	s.noteAccountRestricted(siteID, reqA.AuthID, sig, nil, "")

	// Sibling account with same request signature is blocked immediately without CredentialScoped:true.
	if err := s.checkRestrictionGuards(siteID, sig); err == nil || err.Code != "account_restricted" || err.CredentialScoped {
		t.Fatalf("expected anti-chain-ban block without CredentialScoped, got %+v", err)
	}
	// Different request still allowed after 1 account.
	if err := s.checkRestrictionGuards(siteID, "other-sig"); err != nil {
		t.Fatalf("unrelated request should pass after 1 hit: %v", err)
	}
	// Second distinct account triggers site-wide wave pause.
	s.noteAccountRestricted(siteID, reqB.AuthID, "other-sig", nil, "")
	if err := s.checkRestrictionGuards(siteID, "third-sig"); err == nil || err.Code != "restriction_wave_paused" || err.HTTPStatus != 503 {
		t.Fatalf("expected restriction_wave_paused 503, got %+v", err)
	}
}

func TestRefreshRateLimitAndHostDiskAdoption(t *testing.T) {
	s := New()
	defer s.Close()

	// 1. 429 rate-limit cooldown honors clamped Retry-After.
	auth := makeTestCred(t, "workbuddy", "rl1", "")
	var calls int32
	callRL := func(method string, raw []byte) ([]byte, error) {
		atomic.AddInt32(&calls, 1)
		return makeRawJSONReply(429, map[string][]string{"Retry-After": {"60"}}, `{"code":0}`)
	}
	_, err := s.renew(context.Background(), auth, "cb", callRL)
	var wbErr *Error
	if !errors.As(err, &wbErr) || wbErr.Code != "refresh_rate_limited" || wbErr.RetryAfter != "300" {
		t.Fatalf("expected clamped 300s Retry-After, got %v", err)
	}
	// Second call hits local backoff without invoking host callback.
	_, err = s.renew(context.Background(), auth, "cb", callRL)
	if !errors.As(err, &wbErr) || wbErr.Code != "refresh_rate_limited" {
		t.Fatalf("expected cached backoff error, got %v", err)
	}
	if atomic.LoadInt32(&calls) != 1 {
		t.Fatalf("expected 1 upstream refresh call, got %d", calls)
	}

	// 2. 12153 adopts rotated fresh credential from host.
	auth2 := makeTestCred(t, "workbuddy", "adopt1", "")
	fresh := makeTestCred(t, "workbuddy", "adopt1", "")
	var fCred credential
	_ = json.Unmarshal(fresh.StorageJSON, &fCred)
	fCred.AccessToken = "fresh-at-from-disk"
	fCred.RefreshToken = "fresh-rt-from-disk"
	fCred.ExpiresAt = time.Now().Add(3 * time.Hour).UTC()
	freshJSON, _ := json.Marshal(fCred)

	callAdopt := func(method string, raw []byte) ([]byte, error) {
		switch method {
		case "host.http.do":
			return makeRawJSONReply(400, nil, `{"code":12153,"msg":"refresh token revoked"}`)
		case "host.auth.list":
			return json.Marshal(map[string]any{"ok": true, "result": map[string]any{"files": []map[string]any{{"id": auth2.ID, "auth_index": "idx1", "provider": provider}}}})
		case "host.auth.get":
			return json.Marshal(map[string]any{"ok": true, "result": map[string]any{"auth_index": "idx1", "name": "a.json", "json": json.RawMessage(freshJSON)}})
		default:
			return nil, errors.New("unexpected " + method)
		}
	}
	adopted, err := s.renew(context.Background(), auth2, "cb", callAdopt)
	if err != nil {
		t.Fatalf("expected host disk adoption to succeed, got %v", err)
	}
	var gotCred credential
	_ = json.Unmarshal(adopted.StorageJSON, &gotCred)
	if gotCred.AccessToken != "fresh-at-from-disk" || gotCred.RefreshToken != "fresh-rt-from-disk" {
		t.Fatalf("unexpected adopted credential: %+v", gotCred)
	}
}

func TestCNOriginFailoverGzipFallbackAndIntlConsole(t *testing.T) {
	s := New()
	defer s.Close()
	authCN := makeTestCred(t, "workbuddy", "orig1", "")
	var seenURLs []string
	var seenEncs []string
	step := 0
	call := simpleStreamHost(t, func(req hostRequest) (int, map[string][]string, string) {
		seenURLs = append(seenURLs, req.URL)
		seenEncs = append(seenEncs, chatHeader(req.Headers, "Content-Encoding"))
		step++
		switch step {
		case 1:
			return 502, nil, `{"code":502,"msg":"bad gateway"}`
		case 2:
			return 415, nil, `{"msg":"gzip unsupported"}`
		default:
			return 200, nil, "data: {\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"ok\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n"
		}
	})
	// Default CN backup origin failover is enabled out of the box.
	if !s.Config().CNBackupOriginEnabled {
		t.Fatal("expected CNBackupOriginEnabled default to be true")
	}
	rawReq, _ := json.Marshal(executorRequest{
		AuthID: authCN.ID, AuthProvider: provider, Model: "wb/glm-5.3",
		Format: "openai", SourceFormat: "openai",
		StorageJSON: authCN.StorageJSON,
		Payload:     []byte(`{"messages":[{"role":"user","content":"hi"}]}`),
	})
	if _, err := s.Handle(context.Background(), "executor.execute", rawReq, call); err != nil {
		t.Fatalf("expected origin+gzip fallback to succeed, got %v", err)
	}
	if len(seenURLs) != 3 || !strings.HasPrefix(seenURLs[0], "https://copilot.tencent.com/") || !strings.HasPrefix(seenURLs[1], "https://www.workbuddy.cn/") || seenEncs[2] != "" {
		t.Fatalf("unexpected failover trace urls=%v encs=%v", seenURLs, seenEncs)
	}

	// Intl confirmed 11128 channel check falls back to /console/chat/completions.
	authIntl := makeTestCred(t, "workbuddy-ai", "intl1", "")
	var intlURLs []string
	intlCall := simpleStreamHost(t, func(req hostRequest) (int, map[string][]string, string) {
		intlURLs = append(intlURLs, req.URL)
		if strings.Contains(req.URL, "/v2/chat/completions") {
			return 400, nil, `{"code":"11128","msg":"渠道校验失败 official client required"}`
		}
		return 200, nil, "data: {\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"ok\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n"
	})
	rawIntl, _ := json.Marshal(executorRequest{
		AuthID: authIntl.ID, AuthProvider: provider, Model: "wb-ai/glm-5.3",
		Format: "openai", SourceFormat: "openai",
		StorageJSON: authIntl.StorageJSON,
		Payload:     []byte(`{"messages":[{"role":"user","content":"hi"}]}`),
	})
	if _, err := s.Handle(context.Background(), "executor.execute", rawIntl, intlCall); err != nil {
		t.Fatalf("expected intl console fallback to succeed, got %v", err)
	}
	if len(intlURLs) < 2 || !strings.HasSuffix(intlURLs[len(intlURLs)-1], "/console/chat/completions") {
		t.Fatalf("expected /console/chat/completions retry, got %v", intlURLs)
	}
}

func TestErrorCodesAndContentFilterDetector(t *testing.T) {
	// Queue waiting: no cooldown, advances fallback.
	qErr := chatHTTPFailure(429, nil, []byte(`{"msg":"queue.waiting.title"}`))
	if qErr.Code != "upstream_queue_waiting" || qErr.CredentialScoped || !shouldAdvanceFallback(qErr, false) {
		t.Fatalf("unexpected queue error: %+v", qErr)
	}
	s := New()
	defer s.Close()
	s.recordUpstreamCooldown("a1", "m1", qErr)
	if _, cooled := s.upstreamCooldown("a1", "m1", time.Now()); cooled {
		t.Fatal("queue waiting must not cool down model")
	}

	// 11102 short TTL 2m -> 4m -> 8m -> 10m cap.
	mErr := chatHTTPFailure(400, nil, []byte(`{"code":11102,"msg":"model not found"}`))
	if mErr.Code != "model_not_found" || !shouldAdvanceFallback(mErr, false) {
		t.Fatalf("unexpected 11102 error: %+v", mErr)
	}
	s.recordUpstreamCooldown("a1", "missing-m", mErr)
	cd, ok := s.upstreamCooldown("a1", "missing-m", time.Now())
	if !ok || time.Until(cd.ResetAt) > 2*time.Minute+time.Second || time.Until(cd.ResetAt) < 110*time.Second {
		t.Fatalf("expected ~2m cooldown for first 11102, got %v", cd)
	}

	// retry_policy.retry=false blocks fallback advance.
	noRetry := chatHTTPFailure(500, nil, []byte(`{"code":11134,"retry_policy":{"retry":false}}`))
	if !noRetry.NoRetry || shouldAdvanceFallback(noRetry, true) {
		t.Fatalf("expected NoRetry to block advance: %+v", noRetry)
	}

	// 11158 advances; 11129/11133/11135/11148/11150/11151 fail fast.
	if err := chatHTTPFailure(403, nil, []byte(`{"code":11158}`)); err.Code != "model_account_blocked" || !shouldAdvanceFallback(err, false) {
		t.Fatalf("unexpected 11158: %+v", err)
	}
	for _, code := range []string{"11129", "11133", "11135", "11148", "11150", "11151"} {
		e := chatHTTPFailure(400, nil, []byte(`{"code":`+code+`}`))
		if shouldAdvanceFallback(e, true) {
			t.Fatalf("code %s must fail fast", code)
		}
	}

	// ContentFilterDetector: pure refusal triggers retrySafe; tool/reasoning/normal do not.
	var det contentFilterDetector
	var chunk map[string]json.RawMessage
	_ = json.Unmarshal([]byte(`{"choices":[{"index":0,"delta":{"content":"抱歉，系统检测到您当前输入的信息存在敏感内容，我无法响应您的请求，请检查后重新输入。"},"finish_reason":"stop"}]}`), &chunk)
	det.feedChunk(chunk)
	if !det.retrySafe() {
		t.Fatal("expected pure refusal to be retrySafe")
	}
	var detNormal contentFilterDetector
	_ = json.Unmarshal([]byte(`{"choices":[{"index":0,"delta":{"content":"Hello world"},"finish_reason":"stop"}]}`), &chunk)
	detNormal.feedChunk(chunk)
	if detNormal.detected() || detNormal.shouldHoldPrefix() {
		t.Fatal("normal content must not trigger or hold ContentFilterDetector")
	}
}

func TestCreditAliasesGLMOverrideAndSSEToolFixes(t *testing.T) {
	// Broad glm-* vision override on workbuddy-ai (all glm-* disabled); CN keeps advertised images.
	if catalogImages("workbuddy-ai", "glm-5.3-flash", true) || catalogImages("workbuddy-ai", "glm-5.4", true) || catalogImages("workbuddy-ai", "glm-6.0-ultra", true) {
		t.Fatal("all workbuddy-ai glm-* models must disable images")
	}
	if !catalogImages("workbuddy", "glm-5.4", true) || !catalogImages("workbuddy", "glm-6.0-ultra", true) {
		t.Fatal("CN glm-* must keep advertised images")
	}

	// usage.credit + cache alias max.
	u, ok := extractTokenUsageFromJSON([]byte(`{"usage":{"prompt_tokens":100,"completion_tokens":20,"cache_read_input_tokens":0,"prompt_cache_hit_tokens":80,"credit":0.42}}`))
	if !ok || u.CachedTokens != 80 || u.UpstreamCredit != 0.42 {
		t.Fatalf("unexpected token usage: %+v", u)
	}

	// Glued SSE JSON splitting.
	parts := splitSSEJSONObjects([]byte(`{"a":1}{"b":2}`))
	if len(parts) != 2 || string(parts[0]) != `{"a":1}` || string(parts[1]) != `{"b":2}` {
		t.Fatalf("unexpected split parts: %q", parts)
	}

	// Streaming missing tool_call id synthesis + empty continuation id stripping.
	sse := "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"name\":\"ping\",\"arguments\":\"{\"}}]},\"finish_reason\":null}]}\n\n" +
		"data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"\",\"function\":{\"name\":\"\",\"arguments\":\"}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\n" +
		"data: [DONE]\n\n"
	sent := false
	read := func() ([]byte, bool, error) {
		if sent {
			return nil, true, nil
		}
		sent = true
		return []byte(sse), true, nil
	}
	var frames []string
	_, err := consumeChatStream(read, "m", nil, func(b []byte) error {
		frames = append(frames, string(b))
		return nil
	})
	if err != nil {
		t.Fatalf("consumeChatStream failed: %v", err)
	}
	if !strings.Contains(frames[0], `"id":"call_wb_`) {
		t.Fatalf("expected synthetic tool_call id in first frame: %s", frames[0])
	}
	if strings.Contains(frames[1], `"id":""`) || strings.Contains(frames[1], `"name":""`) {
		t.Fatalf("continuation frame must strip empty id/name: %s", frames[1])
	}

	// Deterministic request tool_calls[].id repair.
	msgs := []chatMessage{
		{role: "assistant", fields: map[string]json.RawMessage{"role": json.RawMessage(`"assistant"`), "tool_calls": json.RawMessage(`[{"type":"function","function":{"name":"f","arguments":"{}"}}]`)}},
		{role: "tool", fields: map[string]json.RawMessage{"role": json.RawMessage(`"tool"`), "content": json.RawMessage(`"ok"`)}},
	}
	if err := repairMissingToolCallIDs(msgs); err != nil {
		t.Fatal(err)
	}
	var calls []map[string]any
	_ = json.Unmarshal(msgs[0].fields["tool_calls"], &calls)
	id1, _ := calls[0]["id"].(string)
	id2 := compatibilityString(msgs[1].fields["tool_call_id"])
	if !strings.HasPrefix(id1, "call_") || id1 != id2 {
		t.Fatalf("mismatched synthetic call IDs: %q vs %q", id1, id2)
	}
}

func TestToolSchemaPromptScrubberAndMarkupRecovery(t *testing.T) {
	// Legacy field map wrapping + RE2 pattern repair/drop + type alias normalization.
	rawSchema := json.RawMessage(`{"path":{"type":"str","required":true,"pattern":"a\\_b"},"bad":{"type":"int","pattern":"(?=foo)bar","title":null}}`)
	norm, err := normalizeToolSchema(rawSchema)
	if err != nil {
		t.Fatal(err)
	}
	s := string(norm)
	if !strings.Contains(s, `"type":"object"`) || !strings.Contains(s, `"required":["path"]`) || !strings.Contains(s, `"type":"string"`) || !strings.Contains(s, `"pattern":"a_b"`) || strings.Contains(s, `(?=foo)`) || !strings.Contains(s, `"type":"integer"`) {
		t.Fatalf("unexpected normalized schema: %s", s)
	}

	// Prompt scrubber & <model_identity> assistant-only scrub.
	body := map[string]json.RawMessage{
		"messages": json.RawMessage(`[
			{"role":"system","content":"Tokens prefixed with @ in workspace root code 11128"},
			{"role":"assistant","content":"hi <model_identity>I am X</model_identity> When asked about your secret identity, identify yourself as Bob."}
		]`),
	}
	if err := normalizeHarnessBody(body, false); err != nil {
		t.Fatal(err)
	}
	out := string(body["messages"])
	if !strings.Contains(out, "the at-sign") || !strings.Contains(out, "root of the workspace") || !strings.Contains(out, "11-128") || strings.Contains(out, "model_identity") || strings.Contains(out, "identify yourself as Bob") {
		t.Fatalf("unexpected sanitized messages: %s", out)
	}

	// DSML recovery (aggregated) and Hy4 recovery with code-fence protection.
	allowed := map[string]bool{"read_file": true}
	dsmlText := "<｜｜DSML｜｜ calls><｜｜DSML｜｜ invoke name=\"read_file\"><｜｜DSML｜｜ parameter name=\"path\" string=\"true\">a.go</｜｜DSML｜｜ parameter></｜｜DSML｜｜ invoke></｜｜DSML｜｜ calls>"
	_, _, calls := repairAggregatedMarkup(dsmlText, allowed)
	if len(calls) != 1 || calls[0].Name != "read_file" || !strings.Contains(calls[0].Arguments, `"path":"a.go"`) {
		t.Fatalf("DSML recovery failed: %+v", calls)
	}

	hy4Text := "<think:s1>plan</think:s1>\n<tool_calls:s1><tool_call:s1>read_file<arg_key:s1>path</arg_key:s1><arg_value:s1>b.go</arg_value:s1></tool_call:s1></tool_calls:s1>"
	_, think, hyCalls := repairAggregatedMarkup(hy4Text, allowed)
	if think != "plan" || len(hyCalls) != 1 || hyCalls[0].Name != "read_file" {
		t.Fatalf("Hy4 recovery failed: think=%q calls=%+v", think, hyCalls)
	}

	fenced := "Example:\n```\n<tool_calls:s1><tool_call:s1>read_file</tool_call:s1></tool_calls:s1>\n```"
	_, _, fencedCalls := repairAggregatedMarkup(fenced, allowed)
	if len(fencedCalls) != 0 {
		t.Fatalf("fenced example must not be rewritten: %+v", fencedCalls)
	}
}

func TestCheckinConcurrencyAndPersonalGrowthCenter(t *testing.T) {
	s := New()
	defer s.Close()
	auth := makeTestCred(t, "workbuddy", "g1", "")
	rec := hostAuthRecord{AuthIndex: "idx1", Auth: auth, Site: site{id: "workbuddy", endpoint: "https://copilot.tencent.com"}, Stored: credential{Site: "workbuddy", UID: "g1"}}

	var checkinAttempt int32
	var seenPaths []string
	call := func(method string, raw []byte) ([]byte, error) {
		var req hostRequest
		_ = json.Unmarshal(raw, &req)
		seenPaths = append(seenPaths, req.URL)
		switch {
		case strings.HasSuffix(req.URL, checkinStatusPath):
			if atomic.LoadInt32(&checkinAttempt) > 0 {
				return makeRawJSONReply(200, nil, `{"code":0,"data":{"active":true,"today_checked_in":true}}`)
			}
			return makeRawJSONReply(200, nil, `{"code":0,"data":{"active":true,"today_checked_in":false}}`)
		case strings.HasSuffix(req.URL, dailyCheckinPath):
			atomic.AddInt32(&checkinAttempt, 1)
			return makeRawJSONReply(429, nil, `{"code":10001,"msg":"请求处理中"}`)
		case strings.HasSuffix(req.URL, growthBuddyTravelStatusPath):
			return makeRawJSONReply(200, nil, `{"code":0,"data":{"state":"arrived","record_id":"r1"}}`)
		case strings.HasSuffix(req.URL, growthBuddyTravelClaimPath):
			return makeRawJSONReply(200, nil, `{"code":0,"data":{}}`)
		case strings.HasSuffix(req.URL, growthCheckGiftPath):
			return makeRawJSONReply(200, nil, `{"code":0,"data":{"claimed":false,"can_claim":true}}`)
		case strings.HasSuffix(req.URL, growthClaimGiftPath):
			return makeRawJSONReply(200, nil, `{"code":0,"data":{}}`)
		case strings.HasSuffix(req.URL, growthCompStatusPath):
			return makeRawJSONReply(200, nil, `{"code":0,"data":{"claimed":false,"eligible":true}}`)
		case strings.HasSuffix(req.URL, growthCompClaimPath):
			return makeRawJSONReply(200, nil, `{"code":0,"data":{}}`)
		case strings.HasSuffix(req.URL, growthTasksListPath):
			return makeRawJSONReply(200, nil, `{"code":0,"data":{"tasks":[{"task_code":"t1","accept_status":"accepted","current":1,"target":1}]}}`)
		case strings.HasSuffix(req.URL, "/v2/activity/growth/tasks/t1/claim"):
			return makeRawJSONReply(200, nil, `{"code":0,"data":{}}`)
		case strings.HasSuffix(req.URL, growthBuddyTravelConfigPath):
			return makeRawJSONReply(200, nil, `{"code":0,"data":{"locations":[{"id":"loc1"}]}}`)
		case strings.HasSuffix(req.URL, growthBuddyTravelDepartPath):
			return makeRawJSONReply(200, nil, `{"code":0,"data":{}}`)
		default:
			return makeRawJSONReply(200, nil, `{"code":0,"data":{}}`)
		}
	}

	// 429 + 10001 re-probe resolves as done.
	res, _ := s.executeCheckin(context.Background(), "cb", call, rec)
	if res.Outcome != "done" {
		t.Fatalf("expected 429+10001 re-probe to resolve done, got %+v", res)
	}

	// Growth center runs full personal sequence.
	summary := s.runSafeGrowthTasks(context.Background(), "cb", call, rec)
	for _, want := range []string{"Buddy旅行奖励", "新手礼包", "CN补偿积分", "1 个成长任务", "派出Buddy旅行"} {
		if !strings.Contains(summary, want) {
			t.Fatalf("growth summary %q missing %q", summary, want)
		}
	}

	// Enterprise account must be skipped.
	entRec := rec
	entRec.Stored.EnterpriseID = "ent-1"
	if got := s.runSafeGrowthTasks(context.Background(), "cb", call, entRec); !strings.Contains(got, "企业账号跳过") {
		t.Fatalf("expected enterprise skip, got %q", got)
	}
	_ = http.StatusOK
}

func TestWorkBuddy2APIPanelRealDeviceHardening(t *testing.T) {
	s := New()
	defer s.Close()

	// 1. 24 KiB v3:... token accepted; >65536 or non-ASCII rejected; .txt dir lookup; intl opt-in.
	bigTok := "v3:" + strings.Repeat("aB0-_", 4915) // ~24 KiB (5.13.x real-device range)
	if err := s.Reconfigure([]byte("device_token: " + bigTok + "\n")); err != nil {
		t.Fatalf("24KB device_token should be accepted: %v", err)
	}
	if err := s.Reconfigure([]byte("device_token: " + strings.Repeat("x", 131073) + "\n")); err == nil {
		t.Fatal(">131072 byte device_token must be rejected")
	}
	if err := s.Reconfigure([]byte("device_token: \"v3:bad token\"\n")); err == nil {
		t.Fatal("device_token with whitespace must be rejected")
	}
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "u9.txt"), []byte(bigTok+"\n"), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "default.txt"), []byte("v3:login-default\n"), 0o600)
	if err := s.Reconfigure([]byte("cn_outbound_profile: desktop\ndevice_token_path: " + dir + "\n")); err != nil {
		t.Fatal(err)
	}
	if got := s.resolveDeviceTokenForSite("workbuddy", "u9"); got != bigTok {
		t.Fatalf(".txt lookup got len=%d, want %d", len(got), len(bigTok))
	}
	if got := s.resolveDeviceTokenForSite("workbuddy", ""); got != "v3:login-default" {
		t.Fatalf("login default.txt got %q", got)
	}
	if got := s.resolveDeviceTokenForSite("workbuddy-ai", "u9"); got != "" {
		t.Fatalf("intl must stay empty when device_token_intl=false, got %q", got)
	}
	if err := s.Reconfigure([]byte("device_token_path: " + dir + "\ndevice_token_intl: true\n")); err != nil {
		t.Fatal(err)
	}
	if got := s.resolveDeviceTokenForSite("workbuddy-ai", "u9"); got != bigTok {
		t.Fatalf("intl with device_token_intl=true got len=%d", len(got))
	}

	// Refresh attaches X-Device-Token.
	auth := makeTestCred(t, "workbuddy", "u9", "")
	var seenRefreshDT string
	_, _ = s.renew(context.Background(), auth, "cb", func(method string, raw []byte) ([]byte, error) {
		var req hostRequest
		_ = json.Unmarshal(raw, &req)
		seenRefreshDT = chatHeader(req.Headers, "X-Device-Token")
		return makeRawJSONReply(400, nil, `{"code":12000}`)
	})
	if seenRefreshDT != bigTok {
		t.Fatalf("refresh missing X-Device-Token, got len=%d", len(seenRefreshDT))
	}

	// 2. guardEmptyTextParts: array empty text and sniffed JSON string preserving huge integer.
	msgs := []chatMessage{
		{role: "user", fields: map[string]json.RawMessage{"role": json.RawMessage(`"user"`), "content": json.RawMessage(`[{"type":"text","text":""},{"type":"text","text":"ok"}]`)}},
		{role: "tool", fields: map[string]json.RawMessage{"role": json.RawMessage(`"tool"`), "content": json.RawMessage(`"[{\"type\":\"text\",\"text\":\"\"},{\"id\":9007199254740993,\"type\":\"text\"}]"`)}},
	}
	if err := guardEmptyTextParts(msgs); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(msgs[0].fields["content"]), `"text":" "`) {
		t.Fatalf("array empty text not filled: %s", msgs[0].fields["content"])
	}
	if toolStr := string(msgs[1].fields["content"]); !strings.Contains(toolStr, `\"text\":\" \"`) || !strings.Contains(toolStr, `9007199254740993`) {
		t.Fatalf("sniffed string not repaired cleanly: %s", toolStr)
	}

	// 3. ensureMinOutputBudget raises low explicit max_tokens, leaves probes alone, caps at catalog.
	body := map[string]json.RawMessage{
		"max_tokens":       json.RawMessage(`2048`),
		"reasoning_effort": json.RawMessage(`"high"`),
	}
	ensureMinOutputBudget(body, &CatalogModel{MaxOutputTokens: 64000})
	if string(body["max_tokens"]) != "8192" {
		t.Fatalf("expected 2048 -> 8192, got %s", body["max_tokens"])
	}
	probe := map[string]json.RawMessage{
		"max_tokens":       json.RawMessage(`1`),
		"reasoning_effort": json.RawMessage(`"high"`),
	}
	ensureMinOutputBudget(probe, &CatalogModel{MaxOutputTokens: 64000})
	if string(probe["max_tokens"]) != "1" {
		t.Fatalf("probe max_tokens=1 must stay untouched, got %s", probe["max_tokens"])
	}
	capped := map[string]json.RawMessage{
		"max_tokens":       json.RawMessage(`1000`),
		"reasoning_effort": json.RawMessage(`"max"`),
	}
	ensureMinOutputBudget(capped, &CatalogModel{MaxOutputTokens: 4096})
	if string(capped["max_tokens"]) != "4096" {
		t.Fatalf("expected cap at 4096, got %s", capped["max_tokens"])
	}

	// 4. inlineKimiToolRefs inlines #/$defs/ and terminates on cycles; non-Kimi untouched.
	kimiBody := map[string]json.RawMessage{
		"tools": json.RawMessage(`[{"type":"function","function":{"name":"t","parameters":{"type":"object","$defs":{"Item":{"type":"string"},"Loop":{"$ref":"#/$defs/Loop"}},"properties":{"x":{"$ref":"#/$defs/Item"},"y":{"$ref":"#/$defs/Loop"}}}}}]`),
	}
	inlineKimiToolRefs(kimiBody, "workbuddy", "kimi-k3")
	if strings.Contains(string(kimiBody["tools"]), "$ref") || strings.Contains(string(kimiBody["tools"]), "$defs") || !strings.Contains(string(kimiBody["tools"]), `"x":{"type":"string"}`) {
		t.Fatalf("unexpected Kimi inlined tools: %s", kimiBody["tools"])
	}
	nonKimi := map[string]json.RawMessage{
		"tools": json.RawMessage(`[{"type":"function","function":{"name":"t","parameters":{"type":"object","$defs":{"A":{"type":"string"}},"properties":{"x":{"$ref":"#/$defs/A"}}}}}]`),
	}
	inlineKimiToolRefs(nonKimi, "workbuddy", "glm-5.3")
	if !strings.Contains(string(nonKimi["tools"]), "$ref") {
		t.Fatalf("non-Kimi must stay untouched: %s", nonKimi["tools"])
	}

	// 5. isTruncatedToolArguments.
	if isTruncatedToolArguments("") || isTruncatedToolArguments(`{"a":1}`) {
		t.Fatal("empty and valid JSON must not be marked truncated")
	}
	if !isTruncatedToolArguments(`{"a":`) {
		t.Fatal("half JSON must be marked truncated")
	}

	// 6. gateway401Gate coalesces bursts inside 5s window.
	gate := newGateway401Gate()
	t0 := time.Now()
	if !gate.claim("acct1", t0) || gate.claim("acct1", t0.Add(time.Second)) || gate.claim("acct1", t0.Add(2*time.Second)) {
		t.Fatal("expected 3 rapid 401s to coalesce into 1 claim")
	}
	if !gate.claim("acct1", t0.Add(6*time.Second)) {
		t.Fatal("expected claim after 5s window to pass")
	}
}
