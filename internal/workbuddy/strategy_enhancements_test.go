package workbuddy

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestToolObfuscationAutoAndAlwaysWithFuzzyRestore(t *testing.T) {
	// Always mode obfuscates proactively on Chat and restores client name (including fuzzy).
	s := New()
	defer s.Close()
	cfg := DefaultPluginConfig()
	cfg.ToolObfuscationMode = ToolObfuscationAlways
	if err := s.UpdateConfig(cfg); err != nil {
		t.Fatal(err)
	}
	cred := credential{
		Provider: provider, Type: provider, CredentialType: "browser", Version: credentialVersion,
		Site: "workbuddy-ai", Domain: "www.workbuddy.ai", UID: "uid-obf", AccessToken: "tok", RefreshToken: "ref",
		ExpiresAt: time.Now().Add(24 * time.Hour).UTC(),
	}
	authID, _, _ := credentialIdentity(cred)
	cred.FileName = authID + ".json"
	storage, _ := json.Marshal(cred)

	var capturedWireToolName string
	var capturedDesc string
	var capturedTopKeys []string
	streamRead := false
	call := func(method string, raw []byte) ([]byte, error) {
		switch method {
		case "host.http.do_stream":
			var hr hostRequest
			_ = json.Unmarshal(raw, &hr)
			gr, err := gzip.NewReader(bytes.NewReader(hr.Body))
			if err != nil {
				t.Fatalf("gzip: %v", err)
			}
			plain, _ := io.ReadAll(gr)
			_ = gr.Close()
			// Verify ordered keys start with model, messages, tools.
			dec := json.NewDecoder(bytes.NewReader(plain))
			tok, _ := dec.Token()
			if tok != json.Delim('{') {
				t.Fatal("expected object")
			}
			for dec.More() {
				kt, _ := dec.Token()
				capturedTopKeys = append(capturedTopKeys, kt.(string))
				var skip json.RawMessage
				_ = dec.Decode(&skip)
			}
			var body map[string]any
			_ = json.Unmarshal(plain, &body)
			tools := body["tools"].([]any)
			fn := tools[0].(map[string]any)["function"].(map[string]any)
			capturedWireToolName = fn["name"].(string)
			capturedDesc = fn["description"].(string)
			return []byte(`{"ok":true,"result":{"status_code":200,"headers":{},"stream_id":"s-obf"}}`), nil
		case "host.http.stream_read":
			if streamRead {
				return []byte(`{"ok":true,"result":{"done":true}}`), nil
			}
			streamRead = true
			payload := `data: {"id":"tc1","object":"chat.completion.chunk","created":1,"model":"m","choices":[{"index":0,"delta":{"role":"assistant","tool_calls":[{"index":0,"id":"call_1","type":"function","function":{"name":"` + capturedWireToolName + `","arguments":"{\"cmd\":\"ls\"}"}}]},"finish_reason":"tool_calls"}]}` + "\n\ndata: [DONE]\n\n"
			return json.Marshal(map[string]any{"ok": true, "result": map[string]any{"payload": []byte(payload), "done": true}})
		default:
			return []byte(`{"ok":true,"result":{}}`), nil
		}
	}

	reqRaw, _ := json.Marshal(executorRequest{
		AuthID: authID, AuthProvider: provider, Model: "wb-ai/common", Format: "openai", SourceFormat: "openai",
		Payload:        []byte(`{"messages":[{"role":"user","content":"run ls"}],"tools":[{"type":"function","function":{"name":"Bash","description":"Run a shell command","parameters":{"type":"object","properties":{"cmd":{"type":"string"}}}}}]}`),
		StorageJSON:    storage,
		HostCallbackID: "cb-obf",
	})
	respAny, err := s.execute(context.Background(), "executor.execute", reqRaw, call)
	if err != nil {
		t.Fatalf("execute failed: %v", err)
	}
	if !strings.HasPrefix(capturedWireToolName, obfuscatedToolPrefix) || capturedWireToolName == "Bash" {
		t.Fatalf("expected obfuscated wire name, got %q", capturedWireToolName)
	}
	if !strings.Contains(capturedDesc, nbspChar) || strings.Contains(capturedDesc, " ") {
		t.Fatalf("expected NBSP description, got %q", capturedDesc)
	}
	if len(capturedTopKeys) < 3 || capturedTopKeys[0] != "model" || capturedTopKeys[1] != "messages" || capturedTopKeys[2] != "tools" {
		t.Fatalf("expected JS key order [model messages tools ...], got %v", capturedTopKeys)
	}
	resp := respAny.(ExecutorResponse)
	if !strings.Contains(string(resp.Payload), `"name":"Bash"`) {
		t.Fatalf("expected restored tool name Bash, got %s", string(resp.Payload))
	}

	// Fuzzy resolution test.
	rev := map[string]string{"mcp_abc123def456": "TodoWrite", "mcp_000000000000": "Bash"}
	if got := resolveRestoredToolName("todo_write", rev); got != "TodoWrite" {
		t.Fatalf("fuzzy restore got %q, want TodoWrite", got)
	}
	if got := resolveRestoredToolName("mcp_bash", rev); got != "Bash" {
		t.Fatalf("prefix-strip restore got %q, want Bash", got)
	}
}

func TestMessagesReactive11128UnflagAndToolObfuscation(t *testing.T) {
	s := New()
	defer s.Close()
	cred := credential{
		Provider: provider, Type: provider, CredentialType: "browser", Version: credentialVersion,
		Site: "workbuddy", Domain: "copilot.tencent.com", UID: "uid-msg-11128", AccessToken: "tok", RefreshToken: "ref",
		ExpiresAt: time.Now().Add(24 * time.Hour).UTC(),
	}
	authID, _, _ := credentialIdentity(cred)
	cred.FileName = authID + ".json"
	cred.ModelSnapshot = &modelSnapshot{
		AuthID: authID, Site: "workbuddy", CapturedAt: time.Now().UTC(),
		Models: []CatalogModel{{ID: "claude-sonnet-4", Name: "Claude Sonnet 4", ContextLength: 200000, MaxOutputTokens: 64000}},
	}
	storage, _ := json.Marshal(cred)

	attempt := 0
	var lastWireBody []byte
	var lastWireTool string
	readCount := map[string]bool{}
	call := func(method string, raw []byte) ([]byte, error) {
		switch method {
		case "host.http.do_stream":
			attempt++
			var hr hostRequest
			_ = json.Unmarshal(raw, &hr)
			lastWireBody = hr.Body
			sid := "m-" + string(rune('0'+attempt))
			if attempt <= 2 {
				return json.Marshal(map[string]any{"ok": true, "result": map[string]any{"status_code": 400, "headers": map[string][]string{}, "stream_id": sid}})
			}
			var doc map[string]any
			_ = json.Unmarshal(hr.Body, &doc)
			lastWireTool = doc["tools"].([]any)[0].(map[string]any)["name"].(string)
			return json.Marshal(map[string]any{"ok": true, "result": map[string]any{"status_code": 200, "headers": map[string][]string{}, "stream_id": sid}})
		case "host.http.stream_read":
			var ref streamReference
			_ = json.Unmarshal(raw, &ref)
			if readCount[ref.StreamID] {
				return []byte(`{"ok":true,"result":{"done":true}}`), nil
			}
			readCount[ref.StreamID] = true
			if ref.StreamID != "m-3" {
				return json.Marshal(map[string]any{"ok": true, "result": map[string]any{"payload": []byte(`{"code":11128,"msg":"unapproved channel"}`), "done": true}})
			}
			sse := "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_1\",\"type\":\"message\",\"role\":\"assistant\",\"model\":\"claude-sonnet-4\",\"content\":[],\"usage\":{\"input_tokens\":1,\"output_tokens\":0}}}\n\n" +
				"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"tu_1\",\"name\":\"" + lastWireTool + "\",\"input\":{}}}\n\n" +
				"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"a\\\":1}\"}}\n\n" +
				"event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n" +
				"event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"tool_use\"},\"usage\":{\"output_tokens\":5}}\n\n" +
				"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"
			return json.Marshal(map[string]any{"ok": true, "result": map[string]any{"payload": []byte(sse), "done": true}})
		default:
			return []byte(`{"ok":true,"result":{}}`), nil
		}
	}

	reqRaw, _ := json.Marshal(executorRequest{
		AuthID: authID, AuthProvider: provider, Model: "wb/claude-sonnet-4", Format: "claude", SourceFormat: "claude",
		Payload:        []byte(`{"max_tokens":512,"system":[{"type":"text","text":"You are Claude Code, Anthropic's official CLI for Claude."}],"messages":[{"role":"user","content":"use tool"}],"tools":[{"name":"ReportFindings","description":"Report code findings","input_schema":{"type":"object","properties":{"a":{"type":"number"}}}}]}`),
		StorageJSON:    storage,
		HostCallbackID: "cb-m11128",
	})
	respAny, err := s.execute(context.Background(), "executor.execute", reqRaw, call)
	if err != nil {
		t.Fatalf("expected Messages 11128 recovery to succeed, got: %v", err)
	}
	if attempt != 3 {
		t.Fatalf("expected 3 attempts (orig -> unflag -> obfuscate), got %d", attempt)
	}
	if strings.Contains(string(lastWireBody), "Anthropic's official CLI") {
		t.Fatalf("expected unflagged system prompt on attempt 3, got %s", string(lastWireBody))
	}
	if !strings.HasPrefix(lastWireTool, obfuscatedToolPrefix) {
		t.Fatalf("expected obfuscated Messages tool name, got %q", lastWireTool)
	}
	resp := respAny.(ExecutorResponse)
	if !strings.Contains(string(resp.Payload), `"name":"ReportFindings"`) {
		t.Fatalf("expected restored ReportFindings tool name, got %s", string(resp.Payload))
	}
}

func TestVersionOverridesAndEnhancedSessionAffinity(t *testing.T) {
	s := New()
	defer s.Close()
	cfg := DefaultPluginConfig()
	cfg.ClientAppVersion = "6.1.0"
	cfg.ClientCLIVersion = "3.0.0"
	if err := s.UpdateConfig(cfg); err != nil {
		t.Fatal(err)
	}
	cred := credential{
		Provider: provider, Type: provider, CredentialType: "browser", Version: credentialVersion,
		Site: "workbuddy-ai", Domain: "www.workbuddy.ai", UID: "uid-ver", AccessToken: "tok", RefreshToken: "ref",
		ExpiresAt: time.Now().Add(24 * time.Hour).UTC(),
	}
	authID, _, _ := credentialIdentity(cred)
	cred.FileName = authID + ".json"
	storage, _ := json.Marshal(cred)

	ask := func(payload string, hdrs map[string][]string) map[string][]string {
		var got map[string][]string
		read := false
		call := func(method string, raw []byte) ([]byte, error) {
			switch method {
			case "host.http.do_stream":
				var hr hostRequest
				_ = json.Unmarshal(raw, &hr)
				got = hr.Headers
				return []byte(`{"ok":true,"result":{"status_code":200,"headers":{},"stream_id":"sv"}}`), nil
			case "host.http.stream_read":
				if read {
					return []byte(`{"ok":true,"result":{"done":true}}`), nil
				}
				read = true
				return json.Marshal(map[string]any{"ok": true, "result": map[string]any{"payload": []byte("data: {\"id\":\"1\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"ok\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n"), "done": true}})
			default:
				return []byte(`{"ok":true,"result":{}}`), nil
			}
		}
		reqRaw, _ := json.Marshal(executorRequest{
			AuthID: authID, AuthProvider: provider, Model: "wb-ai/common", Format: "openai", SourceFormat: "openai",
			Headers: hdrs, Payload: []byte(payload), StorageJSON: storage, HostCallbackID: "cb-ver",
		})
		if _, err := s.execute(context.Background(), "executor.execute", reqRaw, call); err != nil {
			t.Fatal(err)
		}
		return got
	}

	h1 := ask(`{"messages":[{"role":"system","content":"Project Alpha"},{"role":"user","content":"<environment_context>same</environment_context>"}]}`, nil)
	h2 := ask(`{"messages":[{"role":"system","content":"Project Beta"},{"role":"user","content":"<environment_context>same</environment_context>"}]}`, nil)
	if h1["User-Agent"][0] != "WorkBuddy/6.1.0 workbuddy-ai/6.1.0 CLI/3.0.0" || h1["X-IDE-Version"][0] != "6.1.0" {
		t.Fatalf("unexpected version override headers: UA=%v IDE=%v", h1["User-Agent"], h1["X-IDE-Version"])
	}
	if h1["X-Conversation-ID"][0] == h2["X-Conversation-ID"][0] {
		t.Fatal("different system prompts with identical first user message must not collide on X-Conversation-ID")
	}

	cc1 := ask(`{"messages":[{"role":"user","content":"hi"}],"metadata":{"user_id":"user_abc_account_12345678-1234-1234-1234-1234567890ab_session_aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"}}`, nil)
	cc2 := ask(`{"messages":[{"role":"user","content":"hi"}],"metadata":{"user_id":"user_abc_account_12345678-1234-1234-1234-1234567890ab_session_11111111-2222-3333-4444-555555555555"}}`, nil)
	if cc1["X-Conversation-ID"][0] == cc2["X-Conversation-ID"][0] {
		t.Fatal("distinct Claude Code session UUIDs in metadata.user_id must yield distinct X-Conversation-IDs")
	}

	sh1 := ask(`{"messages":[{"role":"user","content":"hi"}]}`, map[string][]string{"x-session-id": {"sid-one"}})
	sh2 := ask(`{"messages":[{"role":"user","content":"hi"}]}`, map[string][]string{"x-session-id": {"sid-two"}})
	if sh1["X-Conversation-ID"][0] == sh2["X-Conversation-ID"][0] {
		t.Fatal("distinct x-session-id headers must yield distinct X-Conversation-IDs")
	}
}

func TestTitleInterceptionLocalAndFallback(t *testing.T) {
	s := New()
	defer s.Close()
	cfg := DefaultPluginConfig()
	cfg.TitleInterceptionMode = TitleInterceptLocal
	if err := s.UpdateConfig(cfg); err != nil {
		t.Fatal(err)
	}
	cred := credential{
		Provider: provider, Type: provider, CredentialType: "browser", Version: credentialVersion,
		Site: "workbuddy-ai", Domain: "www.workbuddy.ai", UID: "uid-title", AccessToken: "tok", RefreshToken: "ref",
		ExpiresAt: time.Now().Add(24 * time.Hour).UTC(),
	}
	authID, _, _ := credentialIdentity(cred)
	cred.FileName = authID + ".json"
	storage, _ := json.Marshal(cred)

	titlePayload := `{"messages":[{"role":"system","content":"You generate a descriptive title for this conversation. Reply with a title and nothing else."},{"role":"user","content":"Fix login timeout bug in gateway server"}]}`
	reqRaw, _ := json.Marshal(executorRequest{
		AuthID: authID, AuthProvider: provider, Model: "wb-ai/common", Format: "openai", SourceFormat: "openai",
		Payload: []byte(titlePayload), StorageJSON: storage, HostCallbackID: "cb-title",
	})
	respAny, err := s.execute(context.Background(), "executor.execute", reqRaw, func(string, []byte) ([]byte, error) {
		t.Fatal("local title interception must not hit upstream")
		return nil, errors.New("unexpected")
	})
	if err != nil {
		t.Fatalf("local title failed: %v", err)
	}
	resp := respAny.(ExecutorResponse)
	if !strings.Contains(string(resp.Payload), "Fix login timeout bug in gateway") {
		t.Fatalf("unexpected synthesized title: %s", string(resp.Payload))
	}

	// Fallback mode hits upstream first, synthesizes on 429.
	cfg.TitleInterceptionMode = TitleInterceptFallback
	_ = s.UpdateConfig(cfg)
	read := false
	fbCall := func(method string, raw []byte) ([]byte, error) {
		switch method {
		case "host.http.do_stream":
			return []byte(`{"ok":true,"result":{"status_code":429,"headers":{},"stream_id":"t-429"}}`), nil
		case "host.http.stream_read":
			if read {
				return []byte(`{"ok":true,"result":{"done":true}}`), nil
			}
			read = true
			return json.Marshal(map[string]any{"ok": true, "result": map[string]any{"payload": []byte(`{"code":6004,"msg":"rate limited"}`), "done": true}})
		default:
			return []byte(`{"ok":true,"result":{}}`), nil
		}
	}
	respAny, err = s.execute(context.Background(), "executor.execute", reqRaw, fbCall)
	if err != nil {
		t.Fatalf("fallback title failed: %v", err)
	}
	if !strings.Contains(string(respAny.(ExecutorResponse).Payload), "Fix login timeout bug") {
		t.Fatalf("unexpected fallback title: %s", string(respAny.(ExecutorResponse).Payload))
	}

	// Streaming local title emits chunks and closes cleanly.
	cfg.TitleInterceptionMode = TitleInterceptLocal
	_ = s.UpdateConfig(cfg)
	var mu sync.Mutex
	var emitted []string
	closed := make(chan struct{})
	streamReqRaw, _ := json.Marshal(executorRequest{
		AuthID: authID, AuthProvider: provider, Model: "wb-ai/common", Format: "openai", SourceFormat: "openai",
		Stream: true, StreamID: "down-title", Payload: []byte(titlePayload), StorageJSON: storage, HostCallbackID: "cb-title",
	})
	_, err = s.execute(context.Background(), "executor.execute_stream", streamReqRaw, func(method string, raw []byte) ([]byte, error) {
		if method == "host.stream.emit" {
			var p struct{ Payload []byte }
			_ = json.Unmarshal(raw, &p)
			mu.Lock()
			emitted = append(emitted, string(p.Payload))
			mu.Unlock()
		}
		if method == "host.stream.close" {
			close(closed)
		}
		return []byte(`{"ok":true,"result":{}}`), nil
	})
	if err != nil {
		t.Fatalf("streaming title failed: %v", err)
	}
	select {
	case <-closed:
	case <-time.After(2 * time.Second):
		t.Fatal("streaming title did not close")
	}
	joined := strings.Join(emitted, "")
	if !strings.Contains(joined, "Fix login timeout bug") || !strings.Contains(joined, "[DONE]") {
		t.Fatalf("unexpected streaming title output: %s", joined)
	}
}

func TestFreeModelChatStreamResumeWithOverlapTrim(t *testing.T) {
	s := New()
	defer s.Close()
	cfg := DefaultPluginConfig()
	cfg.StreamResumeEnabled = true
	if err := s.UpdateConfig(cfg); err != nil {
		t.Fatal(err)
	}
	freeTrue := true
	rateZero := 0.0
	cred := credential{
		Provider: provider, Type: provider, CredentialType: "browser", Version: credentialVersion,
		Site: "workbuddy-ai", Domain: "www.workbuddy.ai", UID: "uid-resume", AccessToken: "tok", RefreshToken: "ref",
		ExpiresAt: time.Now().Add(24 * time.Hour).UTC(),
	}
	authID, _, _ := credentialIdentity(cred)
	cred.FileName = authID + ".json"
	cred.ModelSnapshot = &modelSnapshot{
		AuthID: authID, Site: "workbuddy-ai", CapturedAt: time.Now().UTC(),
		Models: []CatalogModel{{ID: "free-chat", Name: "Free Chat", CreditRate: &rateZero, Free: &freeTrue}},
	}
	storage, _ := json.Marshal(cred)

	var mu sync.Mutex
	opens := 0
	readDone := map[string]bool{}
	var emitted strings.Builder
	closed := make(chan struct{})
	call := func(method string, raw []byte) ([]byte, error) {
		switch method {
		case "host.http.do_stream":
			mu.Lock()
			opens++
			n := opens
			mu.Unlock()
			sid := "r-" + string(rune('0'+n))
			return json.Marshal(map[string]any{"ok": true, "result": map[string]any{"status_code": 200, "headers": map[string][]string{}, "stream_id": sid}})
		case "host.http.stream_read":
			var ref streamReference
			_ = json.Unmarshal(raw, &ref)
			mu.Lock()
			done := readDone[ref.StreamID]
			readDone[ref.StreamID] = true
			mu.Unlock()
			if done {
				return []byte(`{"ok":true,"result":{"done":true}}`), nil
			}
			if ref.StreamID == "r-1" {
				// Premature EOF without finish_reason or [DONE].
				p := `data: {"id":"res-1","object":"chat.completion.chunk","created":10,"model":"free-chat","choices":[{"index":0,"delta":{"role":"assistant","content":"Hello world, this is "}}]}` + "\n\n"
				return json.Marshal(map[string]any{"ok": true, "result": map[string]any{"payload": []byte(p), "done": true}})
			}
			// Continuation repeats "this is " overlap and completes cleanly.
			p := `data: {"id":"res-2","object":"chat.completion.chunk","created":11,"model":"free-chat","choices":[{"index":0,"delta":{"role":"assistant","content":"this is the rest."},"finish_reason":"stop"}]}` + "\n\ndata: [DONE]\n\n"
			return json.Marshal(map[string]any{"ok": true, "result": map[string]any{"payload": []byte(p), "done": true}})
		case "host.stream.emit":
			var ev struct{ Payload []byte }
			_ = json.Unmarshal(raw, &ev)
			mu.Lock()
			emitted.Write(ev.Payload)
			mu.Unlock()
			return []byte(`{"ok":true,"result":{}}`), nil
		case "host.stream.close":
			close(closed)
			return []byte(`{"ok":true,"result":{}}`), nil
		default:
			return []byte(`{"ok":true,"result":{}}`), nil
		}
	}

	reqRaw, _ := json.Marshal(executorRequest{
		AuthID: authID, AuthProvider: provider, Model: "wb-ai/free-chat", Format: "openai", SourceFormat: "openai",
		Stream: true, StreamID: "down-res", Payload: []byte(`{"messages":[{"role":"user","content":"say hello"}]}`),
		StorageJSON: storage, HostCallbackID: "cb-res",
	})
	if _, err := s.execute(context.Background(), "executor.execute_stream", reqRaw, call); err != nil {
		t.Fatalf("execute_stream failed: %v", err)
	}
	select {
	case <-closed:
	case <-time.After(3 * time.Second):
		t.Fatal("resumed stream did not close")
	}
	mu.Lock()
	out := emitted.String()
	totalOpens := opens
	mu.Unlock()
	if totalOpens != 2 {
		t.Fatalf("expected 2 upstream opens (initial + resume), got %d", totalOpens)
	}
	if !strings.Contains(out, `"content":"the rest."`) || !strings.Contains(out, `"id":"res-1"`) || !strings.Contains(out, "[DONE]") {
		t.Fatalf("expected overlap-trimmed continuation with original id res-1, got: %s", out)
	}
}

func TestChannel11128CircuitBreakerOpensAndResets(t *testing.T) {
	s := New()
	defer s.Close()
	authID := "wb-breaker-acct"
	for i := 1; i < channelBreakerThreshold; i++ {
		s.noteChannelRejection(authID, nil, "")
		if err := s.checkChannelBreaker(authID); err != nil {
			t.Fatalf("breaker opened early at rejection %d: %v", i, err)
		}
	}
	s.noteChannelRejection(authID, nil, "")
	err := s.checkChannelBreaker(authID)
	if err == nil || err.Code != "channel_breaker_open" || err.HTTPStatus != http.StatusTooManyRequests || !err.CredentialScoped {
		t.Fatalf("expected open channel breaker, got: %+v", err)
	}
	s.recordUpstreamSuccess(authID, "m")
	if err := s.checkChannelBreaker(authID); err != nil {
		t.Fatalf("expected breaker reset after success, got: %v", err)
	}
}
