package workbuddy

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"testing"
	"time"
)

func makeFallbackTestService(t *testing.T, mode string, minCredits float64, remainingCredits float64) (*Service, string, []byte) {
	t.Helper()
	s := New()
	cfg := DefaultPluginConfig()
	cfg.IntlModelPrefix = false
	cfg.CNModelPrefix = false
	cfg.SmartModelAggregation = true
	cfg.BlockPaidAfterFree = true
	cfg.MinCreditThreshold = minCredits
	cfg.FallbackMode = mode
	if err := s.UpdateConfig(cfg); err != nil {
		t.Fatalf("UpdateConfig failed: %v", err)
	}
	freeTrue := true
	freeFalse := false
	rateZero := 0.0
	rateSG := 0.11
	cred := credential{
		Provider:       provider,
		Type:           provider,
		CredentialType: "browser",
		Version:        credentialVersion,
		Site:           "workbuddy-ai",
		Domain:         "www.workbuddy.ai",
		UID:            "uid-test-fb",
		AccessToken:    "tok-test-fb",
		RefreshToken:   "ref-test-fb",
		ExpiresAt:      time.Now().Add(24 * time.Hour).UTC(),
	}
	authID, _, err := credentialIdentity(cred)
	if err != nil {
		t.Fatalf("credentialIdentity: %v", err)
	}
	cred.FileName = authID + ".json"
	cred.ModelSnapshot = &modelSnapshot{
		AuthID:     authID,
		Site:       "workbuddy-ai",
		CapturedAt: time.Now().UTC(),
		Models: []CatalogModel{
			{ID: "deepseek-v4.1-flash", Name: "DeepSeek-V4.1-Flash", ContextLength: 1000000, MaxOutputTokens: 128000, Efforts: []string{"none", "high"}, CreditRate: &rateZero, Free: &freeTrue},
			{ID: "deepseek-v4.1-flash-sg", Name: "DeepSeek-V4.1-Flash", ContextLength: 1000000, MaxOutputTokens: 128000, Efforts: []string{"none", "high"}, CreditRate: &rateSG, Free: &freeFalse},
			{ID: "hy4.1-flash", Name: "Hy4.1 flash", ContextLength: 960000, MaxOutputTokens: 64000, Efforts: []string{"high"}, CreditRate: &rateZero, Free: &freeTrue},
			{ID: "kimi-k3.2-flash", Name: "Kimi-K3.2-Flash", ContextLength: 1000000, MaxOutputTokens: 128000, Efforts: []string{"low", "high"}, CreditRate: &rateZero, Free: &freeTrue},
		},
		FreeHistory: &modelFreeHistory{
			Canonical: []string{"deepseek-v4.1-flash", "hy4.1-flash", "kimi-k3.2-flash"},
			Exact:     []string{"deepseek-v4.1-flash", "hy4.1-flash", "kimi-k3.2-flash"},
		},
	}
	s.cacheQuota(authID, QuotaSnapshot{
		Site:      "workbuddy-ai",
		Scope:     "personal",
		Total:     375,
		Remaining: remainingCredits,
		FetchedAt: time.Now().UTC(),
	})
	storage, err := json.Marshal(cred)
	if err != nil {
		t.Fatalf("marshal cred: %v", err)
	}
	return s, authID, storage
}

func makeMockChatCall(t *testing.T, statuses map[string]int, bodies map[string]string) (func(string, []byte) ([]byte, error), *[]string) {
	t.Helper()
	var attempted []string
	streamBodies := map[string][]byte{}
	streamRead := map[string]bool{}
	seq := 0
	call := func(method string, raw []byte) ([]byte, error) {
		switch method {
		case "host.log":
			return []byte(`{"ok":true}`), nil
		case "host.http.do_stream":
			var hr hostRequest
			if err := json.Unmarshal(raw, &hr); err != nil {
				t.Fatalf("unmarshal hostRequest: %v", err)
			}
			gr, err := gzip.NewReader(bytes.NewReader(hr.Body))
			if err != nil {
				t.Fatalf("gzip reader: %v", err)
			}
			plain, _ := io.ReadAll(gr)
			_ = gr.Close()
			var payload map[string]any
			_ = json.Unmarshal(plain, &payload)
			m, _ := payload["model"].(string)
			attempted = append(attempted, m)
			seq++
			sid := fmt.Sprintf("s-%d", seq)
			code := http.StatusOK
			if st, ok := statuses[m]; ok {
				code = st
			}
			if b, ok := bodies[m]; ok {
				streamBodies[sid] = []byte(b)
			} else {
				streamBodies[sid] = []byte("data: " + fmt.Sprintf(`{"id":"ok-%s","object":"chat.completion.chunk","created":1,"model":"%s","choices":[{"index":0,"delta":{"role":"assistant","content":"ok"},"finish_reason":"stop"}]}`, m, m) + "\n\ndata: [DONE]\n\n")
			}
			res, _ := json.Marshal(map[string]any{"ok": true, "result": map[string]any{"status_code": code, "headers": map[string][]string{}, "stream_id": sid}})
			return res, nil
		case "host.http.stream_read":
			var ref streamReference
			_ = json.Unmarshal(raw, &ref)
			if streamRead[ref.StreamID] {
				res, _ := json.Marshal(map[string]any{"ok": true, "result": map[string]any{"payload": []byte{}, "done": true}})
				return res, nil
			}
			streamRead[ref.StreamID] = true
			res, _ := json.Marshal(map[string]any{"ok": true, "result": map[string]any{"payload": streamBodies[ref.StreamID], "done": true}})
			return res, nil
		case "host.http.stream_close":
			return []byte(`{"ok":true}`), nil
		default:
			return []byte(`{"ok":true}`), nil
		}
	}
	return call, &attempted
}

func makeTestExecReq(authID string, storage []byte) []byte {
	req := executorRequest{
		AuthID:         authID,
		AuthProvider:   provider,
		Model:          "deepseek-v4.1-flash",
		Format:         "openai",
		SourceFormat:   "openai",
		Payload:        []byte(`{"model":"deepseek-v4.1-flash","messages":[{"role":"user","content":"hi"}]}`),
		StorageJSON:    storage,
		HostCallbackID: "cb-1",
	}
	raw, _ := json.Marshal(req)
	return raw
}

func TestFallbackSmartWithCreditsGoesToSG(t *testing.T) {
	s, authID, storage := makeFallbackTestService(t, FallbackModeSmart, 10, 350)
	resetEpoch := time.Now().Add(2 * time.Hour).Unix()
	call, attempted := makeMockChatCall(t,
		map[string]int{"deepseek-v4.1-flash": 429, "deepseek-v4.1-flash-sg": 200},
		map[string]string{"deepseek-v4.1-flash": fmt.Sprintf(`{"code":6004,"msg":"limit","resetAt":%d}`, resetEpoch)},
	)
	respAny, err := s.execute(context.Background(), "executor.execute", makeTestExecReq(authID, storage), call)
	if err != nil {
		t.Fatalf("expected seamless fallback to -sg, got err: %v", err)
	}
	resp := respAny.(ExecutorResponse)
	var out map[string]any
	_ = json.Unmarshal(resp.Payload, &out)
	if out["model"] != "deepseek-v4.1-flash" {
		t.Fatalf("expected client-facing model deepseek-v4.1-flash, got %v", out["model"])
	}
	if len(*attempted) != 2 || (*attempted)[0] != "deepseek-v4.1-flash" || (*attempted)[1] != "deepseek-v4.1-flash-sg" {
		t.Fatalf("unexpected attempt order: %v", *attempted)
	}
	// Second request should skip cooled deepseek-v4.1-flash directly to -sg
	_, err = s.execute(context.Background(), "executor.execute", makeTestExecReq(authID, storage), call)
	if err != nil {
		t.Fatalf("second request failed: %v", err)
	}
	if len(*attempted) != 3 || (*attempted)[2] != "deepseek-v4.1-flash-sg" {
		t.Fatalf("expected second request to go directly to -sg without probing cooled free model, got %v", *attempted)
	}
}

func TestFallbackSmartWithoutCreditsGoesToHYThenKimi(t *testing.T) {
	s, authID, storage := makeFallbackTestService(t, FallbackModeSmart, 10, 5)
	resetEpoch := time.Now().Add(2 * time.Hour).Unix()
	call, attempted := makeMockChatCall(t,
		map[string]int{"deepseek-v4.1-flash": 429, "hy4.1-flash": 429, "kimi-k3.2-flash": 200},
		map[string]string{
			"deepseek-v4.1-flash": fmt.Sprintf(`{"code":6004,"msg":"limit","resetAt":%d}`, resetEpoch),
			"hy4.1-flash":         fmt.Sprintf(`{"code":6004,"msg":"limit","resetAt":%d}`, resetEpoch+600),
		},
	)
	_, err := s.execute(context.Background(), "executor.execute", makeTestExecReq(authID, storage), call)
	if err != nil {
		t.Fatalf("expected fallback to kimi when credits < threshold, got err: %v", err)
	}
	// Should skip -sg because credits (5) < threshold (10), try hy4.1-flash (429), then succeed on kimi-k3.2-flash
	if len(*attempted) != 3 || (*attempted)[0] != "deepseek-v4.1-flash" || (*attempted)[1] != "hy4.1-flash" || (*attempted)[2] != "kimi-k3.2-flash" {
		t.Fatalf("unexpected attempt order: %v", *attempted)
	}
}

func TestFallbackPureExhaustedWithoutCreditsReturns6004(t *testing.T) {
	s, authID, storage := makeFallbackTestService(t, FallbackModePure, 10, 5)
	resetEpoch := time.Now().Add(2 * time.Hour).Unix()
	call, attempted := makeMockChatCall(t,
		map[string]int{"deepseek-v4.1-flash": 429},
		map[string]string{"deepseek-v4.1-flash": fmt.Sprintf(`{"code":6004,"msg":"limit","resetAt":%d}`, resetEpoch)},
	)
	_, err := s.execute(context.Background(), "executor.execute", makeTestExecReq(authID, storage), call)
	if err == nil {
		t.Fatalf("expected error in pure mode with low credits")
	}
	var wbErr *Error
	if !errors.As(err, &wbErr) || wbErr.HTTPStatus != 429 || wbErr.UpstreamCode != "6004" {
		t.Fatalf("expected 429/6004 error, got: %v", err)
	}
	if len(*attempted) != 1 || (*attempted)[0] != "deepseek-v4.1-flash" {
		t.Fatalf("pure mode must never attempt hy/kimi/sg when credits low, got: %v", *attempted)
	}
}

func TestFallbackNoviceNeverUsesSG(t *testing.T) {
	s, authID, storage := makeFallbackTestService(t, FallbackModeNovice, 10, 350)
	resetEpoch := time.Now().Add(2 * time.Hour).Unix()
	call, attempted := makeMockChatCall(t,
		map[string]int{"deepseek-v4.1-flash": 429, "hy4.1-flash": 429, "kimi-k3.2-flash": 429},
		map[string]string{
			"deepseek-v4.1-flash": fmt.Sprintf(`{"code":6004,"msg":"limit","resetAt":%d}`, resetEpoch),
			"hy4.1-flash":         fmt.Sprintf(`{"code":6004,"msg":"limit","resetAt":%d}`, resetEpoch+60),
			"kimi-k3.2-flash":     fmt.Sprintf(`{"code":6004,"msg":"limit","resetAt":%d}`, resetEpoch+120),
		},
	)
	_, err := s.execute(context.Background(), "executor.execute", makeTestExecReq(authID, storage), call)
	if err == nil {
		t.Fatalf("expected 429 error when all 3 free models cooled in novice mode")
	}
	if len(*attempted) != 3 || (*attempted)[2] != "kimi-k3.2-flash" {
		t.Fatalf("novice mode should try exactly DS->HY->Kimi and never SG, got: %v", *attempted)
	}
}

func TestFallbackCustomFreeModelsAndSkipsNonFree(t *testing.T) {
	s, authID, storage := makeFallbackTestService(t, FallbackModeNovice, 10, 350)
	cfg := s.Config()
	// Reverse order: kimi first, then deepseek-v4.1-flash-sg (paid - must be skipped in free list!), then hy4.1-flash
	cfg.FallbackFreeModels = "kimi-k3.2-flash,deepseek-v4.1-flash-sg,hy4.1-flash"
	if err := s.UpdateConfig(cfg); err != nil {
		t.Fatalf("UpdateConfig: %v", err)
	}
	resetEpoch := time.Now().Add(2 * time.Hour).Unix()
	call, attempted := makeMockChatCall(t,
		map[string]int{"deepseek-v4.1-flash": 429, "kimi-k3.2-flash": 429, "hy4.1-flash": 200},
		map[string]string{
			"deepseek-v4.1-flash": fmt.Sprintf(`{"code":6004,"msg":"limit","resetAt":%d}`, resetEpoch),
			"kimi-k3.2-flash":     fmt.Sprintf(`{"code":6004,"msg":"limit","resetAt":%d}`, resetEpoch+60),
		},
	)
	_, err := s.execute(context.Background(), "executor.execute", makeTestExecReq(authID, storage), call)
	if err != nil {
		t.Fatalf("expected custom free list to succeed on hy4.1-flash, got: %v", err)
	}
	if len(*attempted) != 3 || (*attempted)[0] != "deepseek-v4.1-flash" || (*attempted)[1] != "kimi-k3.2-flash" || (*attempted)[2] != "hy4.1-flash" {
		t.Fatalf("expected custom order DS->Kimi->HY (skipping paid -sg), got: %v", *attempted)
	}
}

func makeCNFallbackTestService(t *testing.T, mode string, minCredits, remainingCredits float64) (*Service, string, []byte) {
	t.Helper()
	s := New()
	cfg := DefaultPluginConfig()
	cfg.IntlModelPrefix = false
	cfg.CNModelPrefix = false
	cfg.SmartModelAggregation = true
	cfg.BlockPaidAfterFree = true
	cfg.MinCreditThreshold = minCredits
	cfg.FallbackMode = mode
	if err := s.UpdateConfig(cfg); err != nil {
		t.Fatalf("UpdateConfig failed: %v", err)
	}
	freeTrue := true
	freeFalse := false
	rateZero := 0.0
	rateDS := 0.11
	rateKimi := 0.10
	cred := credential{
		Provider:       provider,
		Type:           provider,
		CredentialType: "browser",
		Version:        credentialVersion,
		Site:           "workbuddy",
		Domain:         "copilot.tencent.com",
		UID:            "uid-cn-fb",
		AccessToken:    "tok-cn-fb",
		RefreshToken:   "ref-cn-fb",
		ExpiresAt:      time.Now().Add(24 * time.Hour).UTC(),
	}
	authID, _, err := credentialIdentity(cred)
	if err != nil {
		t.Fatalf("credentialIdentity: %v", err)
	}
	cred.FileName = authID + ".json"
	cred.ModelSnapshot = &modelSnapshot{
		AuthID:     authID,
		Site:       "workbuddy",
		CapturedAt: time.Now().UTC(),
		Models: []CatalogModel{
			{ID: "deepseek-v4.1-flash", Name: "DeepSeek-V4.1-Flash", ContextLength: 1000000, MaxOutputTokens: 128000, Efforts: []string{"none", "high"}, CreditRate: &rateDS, Free: &freeFalse},
			{ID: "hy4.1-flash", Name: "Hy4.1 flash", ContextLength: 960000, MaxOutputTokens: 64000, Efforts: []string{"high"}, CreditRate: &rateZero, Free: &freeTrue},
			{ID: "kimi-k3.2-flash", Name: "Kimi-K3.2-Flash", ContextLength: 1000000, MaxOutputTokens: 128000, Efforts: []string{"low", "high"}, CreditRate: &rateKimi, Free: &freeFalse},
		},
		FreeHistory: &modelFreeHistory{
			Canonical: []string{"hy4.1-flash"},
			Exact:     []string{"hy4.1-flash"},
		},
	}
	s.cacheQuota(authID, QuotaSnapshot{
		Site:      "workbuddy",
		Scope:     "personal",
		Total:     2300,
		Remaining: remainingCredits,
		FetchedAt: time.Now().UTC(),
	})
	storage, _ := json.Marshal(cred)
	return s, authID, storage
}

func TestFallbackCNWithCreditsRunsPrimary(t *testing.T) {
	s, authID, storage := makeCNFallbackTestService(t, FallbackModeSmart, 10, 1685)
	call, attempted := makeMockChatCall(t, map[string]int{"deepseek-v4.1-flash": 200}, nil)
	_, err := s.execute(context.Background(), "executor.execute", makeTestExecReq(authID, storage), call)
	if err != nil {
		t.Fatalf("expected CN with credits to run deepseek-v4.1-flash, got: %v", err)
	}
	if len(*attempted) != 1 || (*attempted)[0] != "deepseek-v4.1-flash" {
		t.Fatalf("unexpected CN attempt: %v", *attempted)
	}
}

func TestFallbackCNWithoutCreditsFallsBackToHYAndSkipsPaidKimi(t *testing.T) {
	s, authID, storage := makeCNFallbackTestService(t, FallbackModeSmart, 10, 5)
	// Configure kimi first in free list to prove paid kimi on CN is skipped safely!
	cfg := s.Config()
	cfg.FallbackFreeModels = "kimi-k3.2-flash,hy4.1-flash"
	_ = s.UpdateConfig(cfg)
	call, attempted := makeMockChatCall(t, map[string]int{"hy4.1-flash": 200}, nil)
	respAny, err := s.execute(context.Background(), "executor.execute", makeTestExecReq(authID, storage), call)
	if err != nil {
		t.Fatalf("expected CN without credits to fall back to free hy4.1-flash, got: %v", err)
	}
	resp := respAny.(ExecutorResponse)
	var out map[string]any
	_ = json.Unmarshal(resp.Payload, &out)
	if out["model"] != "deepseek-v4.1-flash" {
		t.Fatalf("expected client-facing model deepseek-v4.1-flash, got %v", out["model"])
	}
	if len(*attempted) != 1 || (*attempted)[0] != "hy4.1-flash" {
		t.Fatalf("expected CN to skip paid deepseek & paid kimi and go straight to free hy4.1-flash, got: %v", *attempted)
	}
}

func TestFallback14003AndSmart14018AdvanceToFree(t *testing.T) {
	// 14003 capacity saturation must advance fallback chain.
	s, authID, storage := makeFallbackTestService(t, FallbackModeSmart, 10, 350)
	call, attempted := makeMockChatCall(t,
		map[string]int{"deepseek-v4.1-flash": 429, "deepseek-v4.1-flash-sg": 200},
		map[string]string{"deepseek-v4.1-flash": `{"code":14003,"msg":"saturated"}`},
	)
	respAny, err := s.execute(context.Background(), "executor.execute", makeTestExecReq(authID, storage), call)
	if err != nil {
		t.Fatalf("expected 14003 to advance to -sg, got err: %v", err)
	}
	resp := respAny.(ExecutorResponse)
	if got := resp.Headers["X-Resolved-Model"]; len(got) != 1 || got[0] != "deepseek-v4.1-flash-sg" {
		t.Fatalf("expected X-Resolved-Model deepseek-v4.1-flash-sg, got %v", got)
	}
	if len(*attempted) != 2 || (*attempted)[0] != "deepseek-v4.1-flash" || (*attempted)[1] != "deepseek-v4.1-flash-sg" {
		t.Fatalf("unexpected 14003 attempt order: %v", *attempted)
	}

	// Smart mode 14018 on paid -sg must advance to free hy4.1-flash instead of aborting as CredentialScoped!
	s2, authID2, storage2 := makeFallbackTestService(t, FallbackModeSmart, 10, 350)
	call2, attempted2 := makeMockChatCall(t,
		map[string]int{"deepseek-v4.1-flash": 429, "deepseek-v4.1-flash-sg": 400, "hy4.1-flash": 200},
		map[string]string{
			"deepseek-v4.1-flash":    `{"code":14003,"msg":"saturated"}`,
			"deepseek-v4.1-flash-sg": `{"code":14018,"msg":"credits exhausted"}`,
		},
	)
	respAny2, err := s2.execute(context.Background(), "executor.execute", makeTestExecReq(authID2, storage2), call2)
	if err != nil {
		t.Fatalf("expected smart mode 14018 on paid candidate to fall through to free hy4.1-flash, got: %v", err)
	}
	if got := respAny2.(ExecutorResponse).Headers["X-Resolved-Model"]; len(got) != 1 || got[0] != "hy4.1-flash" {
		t.Fatalf("expected X-Resolved-Model hy4.1-flash, got %v", got)
	}
	if len(*attempted2) != 3 || (*attempted2)[2] != "hy4.1-flash" {
		t.Fatalf("unexpected smart 14018 attempt order: %v", *attempted2)
	}
	// Cached credits should now be zeroed by 14018!
	if cached := s2.cachedBilling(authID2); cached.Quota == nil || cached.Quota.Remaining != 0 {
		t.Fatalf("expected 14018 to zero cached remaining credits, got %+v", cached.Quota)
	}
}

func TestFallbackPrimaryWildcardAndStreamingPrebufferAdvance(t *testing.T) {
	s, authID, storage := makeFallbackTestService(t, FallbackModeNovice, 10, 350)
	cfg := s.Config()
	cfg.FallbackPrimaryModels = "*"
	if err := s.UpdateConfig(cfg); err != nil {
		t.Fatal(err)
	}
	// Request hy4.1-flash (not deepseek-v4.1-flash); wildcard matches it, first returns 200 + SSE error 6004!
	call, attempted := makeMockChatCall(t,
		map[string]int{"hy4.1-flash": 200, "kimi-k3.2-flash": 200},
		map[string]string{
			"hy4.1-flash": "event: error\ndata: {\"code\":6004,\"msg\":\"limit\"}\n\n",
		},
	)
	req := executorRequest{
		AuthID: authID, AuthProvider: provider, Model: "hy4.1-flash",
		Format: "openai", SourceFormat: "openai", Stream: true, StreamID: "down-fb",
		Payload:        []byte(`{"model":"hy4.1-flash","messages":[{"role":"user","content":"hi"}]}`),
		StorageJSON:    storage,
		HostCallbackID: "cb-fb-stream",
	}
	raw, _ := json.Marshal(req)
	respAny, err := s.execute(context.Background(), "executor.execute_stream", raw, call)
	if err != nil {
		t.Fatalf("expected streaming fallback on 200+SSE error to succeed, got: %v", err)
	}
	resp := respAny.(executorStreamResponse)
	if got := resp.Headers["X-Resolved-Model"]; len(got) != 1 || got[0] != "kimi-k3.2-flash" {
		t.Fatalf("expected X-Resolved-Model kimi-k3.2-flash, got %v", got)
	}
	if len(*attempted) != 2 || (*attempted)[0] != "hy4.1-flash" || (*attempted)[1] != "kimi-k3.2-flash" {
		t.Fatalf("unexpected streaming fallback attempt order: %v", *attempted)
	}
	s.Close()
}
