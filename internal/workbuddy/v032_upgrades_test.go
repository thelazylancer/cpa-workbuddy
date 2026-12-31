package workbuddy

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestV032OutboundIdentityAndDeviceProfile(t *testing.T) {
	s := New()
	defer s.Close()

	auth := makeTestCred(t, "workbuddy-ai", "intl-user-1", "")
	prep, err := s.prepareChat(executorRequest{
		AuthID: auth.ID, AuthProvider: provider, Model: "wb-ai/deepseek-v4.1-flash",
		Format: "openai", SourceFormat: "openai",
		StorageJSON: auth.StorageJSON,
		Headers:     map[string][]string{"X-Auth-Method": {"bearer"}, "X-Userinfo": {"stale"}},
		Payload:     []byte(`{"messages":[{"role":"user","content":"hello"}]}`),
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	h := prep.request.Headers
	if _, ok := h["X-Auth-Method"]; ok {
		t.Fatal("X-Auth-Method must not be sent")
	}
	if _, ok := h["X-Userinfo"]; ok {
		t.Fatal("X-Userinfo must not be sent")
	}
	if h["X-Client-Platform"][0] != "macos" || h["X-Client-Product"][0] != "workbuddy-ai" || h["X-Client-Version"][0] != globalAppVersion {
		t.Fatalf("unexpected intl client headers: %+v", h)
	}
	if h["X-Stainless-OS"][0] != "MacOS" || h["X-Stainless-Arch"][0] != "arm64" {
		t.Fatalf("unexpected stainless os/arch: %s/%s", h["X-Stainless-OS"][0], h["X-Stainless-Arch"][0])
	}
	if h["X-Private-Data"][0] != "true" || h["X-Agent-Core"][0] != "agent-cli" {
		t.Fatalf("unexpected privacy/core headers: %+v", h)
	}
	if _, ok := h["X-Feature-Module"]; !ok {
		t.Fatal("X-Feature-Module must be present (empty string)")
	}
	if !strings.Contains(chatHeader(h, "baggage"), "workbuddy.prompt_request_id=") {
		t.Fatalf("baggage missing: %v", h["baggage"])
	}
	ua := workbuddyAICheckinUserAgent()
	if !strings.Contains(ua, "Macintosh; Intel Mac OS X 10_15_7") {
		t.Fatalf("intl checkin UA must stay macOS, got %q", ua)
	}

	// Deterministic profile per seed.
	p1 := deviceProfileForSeed("seed-a")
	p2 := deviceProfileForSeed("seed-a")
	if p1 != p2 || p1.platformVersion() == "" {
		t.Fatalf("device profile not deterministic: %+v vs %+v", p1, p2)
	}
}

func TestV032GluedBillingHeaderAndInitiator(t *testing.T) {
	got := compatibilityUnflag("x-anthropic-billing-header: cc_version=2.1.345; cch=; hello user prompt")
	if got != "hello user prompt" {
		t.Fatalf("glued billing header ate user text: got %q", got)
	}
	got2 := compatibilityUnflag("x-anthropic-billing-header: cc_version=2.1.280;\nkeep next line")
	if got2 != "keep next line" {
		t.Fatalf("standalone billing header mismatch: got %q", got2)
	}

	// initiator omitted when last message is tool.
	body := map[string]json.RawMessage{
		"model":    json.RawMessage(`"deepseek-v4.1-flash"`),
		"messages": json.RawMessage(`[{"role":"user","content":"hi"},{"role":"tool","tool_call_id":"c1","content":"ok"}]`),
	}
	if err := addChatGrowth(body, "conv-1", "DeepSeek"); err != nil {
		t.Fatal(err)
	}
	var vars map[string]json.RawMessage
	if err := json.Unmarshal(body["extra_vars"], &vars); err != nil {
		t.Fatal(err)
	}
	if _, ok := vars["initiator"]; ok {
		t.Fatalf("initiator must be omitted after tool turn, got %s", vars["initiator"])
	}
}

func TestV032ReasoningValidationEmptyTurnsAndToolChoice(t *testing.T) {
	// Reject non-string reasoning on any role (prevents 400/11101).
	_, err := readChatMessages(json.RawMessage(`[{"role":"assistant","content":"ok","reasoning":{"bad":1}}]`), false)
	if err == nil {
		t.Fatal("non-string reasoning must be rejected")
	}
	_, err = readChatMessages(json.RawMessage(`[{"role":"user","content":"hi","reasoning":123}]`), false)
	if err == nil {
		t.Fatal("non-string reasoning on user role must be rejected")
	}

	// cleanEmptyChatTurns drops empty system & empty assistant, preserves thinking turn.
	msgs := []chatMessage{
		{role: "system", fields: map[string]json.RawMessage{"role": json.RawMessage(`"system"`), "content": json.RawMessage(`""`)}},
		{role: "user", fields: map[string]json.RawMessage{"role": json.RawMessage(`"user"`), "content": json.RawMessage(`"hi"`)}},
		{role: "assistant", fields: map[string]json.RawMessage{"role": json.RawMessage(`"assistant"`), "content": json.RawMessage(`[]`)}},
		{role: "assistant", fields: map[string]json.RawMessage{"role": json.RawMessage(`"assistant"`), "content": json.RawMessage(`[]`), "reasoning": json.RawMessage(`"thinking..."`)}},
	}
	cleaned := cleanEmptyChatTurns(msgs)
	if len(cleaned) != 2 {
		t.Fatalf("cleaned len = %d, want 2", len(cleaned))
	}
	if string(cleaned[1].fields["content"]) != "null" {
		t.Fatalf("thinking turn content = %s, want null", cleaned[1].fields["content"])
	}

	// tool_choice allowed_tools + disable_parallel_tool_use.
	tcBody := map[string]json.RawMessage{
		"tools":       json.RawMessage(`[{"type":"function","function":{"name":"a","parameters":{"type":"object"}}},{"type":"function","function":{"name":"b","parameters":{"type":"object"}}}]`),
		"tool_choice": json.RawMessage(`{"type":"allowed_tools","mode":"any","disable_parallel_tool_use":true,"tools":[{"name":"b"}]}`),
	}
	if _, err := fitChatTools(tcBody, nil); err != nil {
		t.Fatal(err)
	}
	if string(tcBody["parallel_tool_calls"]) != "false" {
		t.Fatalf("parallel_tool_calls = %s, want false", tcBody["parallel_tool_calls"])
	}
	if string(tcBody["tool_choice"]) != `"required"` {
		t.Fatalf("tool_choice = %s, want required", tcBody["tool_choice"])
	}
	if !strings.Contains(string(tcBody["tools"]), `"b"`) || strings.Contains(string(tcBody["tools"]), `"a"`) {
		t.Fatalf("tools not filtered properly: %s", tcBody["tools"])
	}
}

func TestV032Checkin10001EnterpriseUnlimitedAndPointFilter(t *testing.T) {
	// 1. 10001 dual semantics.
	if !isAlreadyCheckedInMessage("今日已签到") || !isAlreadyCheckedInMessage("already checked in") || !isAlreadyCheckedInMessage("") {
		t.Fatal("expected already-checked-in messages to match")
	}
	if isAlreadyCheckedInMessage("签到失败，请稍后重试") {
		t.Fatal("transient 10001 failure must NOT be treated as already checked in")
	}

	// 2. Enterprise unlimited (-1).
	rec := hostAuthRecord{Site: site{id: "workbuddy"}, Stored: credential{EnterpriseID: "ent-1"}}
	entSnap := buildEnterpriseQuotaSnapshot(rec, enterpriseUsageDTO{LimitNum: -1, Credit: 42}, time.Now())
	if entSnap.PlanName != "Enterprise (Unlimited)" || entSnap.Total != 0 || entSnap.Remaining != 0 || entSnap.Used != 42 {
		t.Fatalf("unexpected unlimited enterprise snapshot: %+v", entSnap)
	}

	// 3. Resource point packages skipped; TCACA_code_053_E7ena9i4Ov recognized.
	if !extraPackageCodes["TCACA_code_053_E7ena9i4Ov"] {
		t.Fatal("missing intl checkin bonus package code")
	}
	now := time.Now().In(beijingLocation)
	futureExpiry := now.AddDate(0, 0, 2).Format("2006-01-02")
	recIntl := hostAuthRecord{Site: site{id: "workbuddy-ai"}}
	sum := resourceSummaryDTO{
		Packages: []summaryPackageDTO{
			{PackageCode: "POINT_PKG", CapacityUnit: "point", CycleTotalCapacity: 9999, CycleUsedCapacity: 0},
			{PackageCode: "TCACA_code_053_E7ena9i4Ov", CapacityUnit: "credit", CycleTotalCapacity: 100, CycleUsedCapacity: 20},
		},
	}
	pkgs := []resourcePackageDTO{
		{PackageCode: "POINT_PKG", OriginUnit: "points", CycleCapacitySizePrecise: 9999, CycleCapacityRemainPrec: 9999, CycleEndTime: json.RawMessage(`"2027-01-10 00:00:00"`)},
		{PackageCode: "TCACA_code_053_E7ena9i4Ov", CapacityUnit: "credit", CycleCapacitySizePrecise: 100, CycleCapacityRemainPrec: 80, CycleEndTime: json.RawMessage(`"` + futureExpiry + ` 23:59:59"`)},
	}
	snap := buildPersonalQuotaSnapshot(recIntl, sum, pkgs, now)
	if snap.Total != 100 || snap.Remaining != 80 {
		t.Fatalf("point package leaked into credit total: %+v", snap)
	}
	if len(snap.ExpiryBuckets) != 1 || snap.ExpiryBuckets[0].Date != futureExpiry || snap.ExpiryBuckets[0].Remaining != 80 {
		t.Fatalf("unexpected expiry buckets: %+v", snap.ExpiryBuckets)
	}

	// Deduct from cached credits updates expiry buckets.
	s := New()
	defer s.Close()
	s.cacheQuota("acct-1", snap)
	s.deductCachedCredits("acct-1", 30)
	cached := s.cachedBilling("acct-1")
	if cached.Quota == nil || cached.Quota.Remaining != 50 || len(cached.Quota.ExpiryBuckets) != 1 || cached.Quota.ExpiryBuckets[0].Remaining != 50 {
		t.Fatalf("deductCachedCredits did not decrement expiry bucket: %+v", cached.Quota)
	}
}

func TestV032SessionPresenceAndErrors(t *testing.T) {
	s := New()
	defer s.Close()

	// Auth gateway HTML 401 vs externalRevocation.
	if !isAuthGatewayUnavailable(401, map[string][]string{"Content-Type": {"text/html"}}, []byte("<html><title>401 Authorization Required</title>openresty</html>")) {
		t.Fatal("expected APISIX/openresty HTML 401 to be detected")
	}
	if reason := authenticationReason(401, nil, []byte(`{"externalRevocation":true}`)); reason != "revoked" {
		t.Fatalf("externalRevocation reason = %q, want revoked", reason)
	}

	// 6023 / 14024 / empty body.
	if err := chatHTTPFailure(429, nil, []byte(`{"code":6023}`)); err.UpstreamCode != "6023" || err.CredentialScoped {
		t.Fatalf("unexpected 6023 error: %+v", err)
	}
	if err := chatHTTPFailure(429, nil, []byte(`{"code":14024}`)); err.UpstreamCode != "14024" || err.CredentialScoped {
		t.Fatalf("unexpected 14024 error: %+v", err)
	}
	if err := chatHTTPFailure(503, nil, nil); !strings.Contains(err.Message, "empty body") {
		t.Fatalf("empty body hint missing: %+v", err)
	}

	// Sanitize URL creds and IPs.
	if got := sanitizeLogError("dial http://user:secret@192.168.1.5:7902 failed"); strings.Contains(got, "secret") || strings.Contains(got, "192.168.1.5") {
		t.Fatalf("sanitizeLogError leaked secret/ip: %q", got)
	}

	// session_presence report/heartbeat/status header contract.
	var seenReport, seenHB, seenStatus bool
	chosen, _ := selectSite("workbuddy-ai")
	stored := credential{Site: "workbuddy-ai", UID: "u1", AccessToken: "tok", DeviceID: "11111111-2222-4333-8444-555555555555"}
	call := func(method string, raw []byte) ([]byte, error) {
		var req hostRequest
		_ = json.Unmarshal(raw, &req)
		switch {
		case strings.HasSuffix(req.URL, sessionReportPath):
			seenReport = true
			if chatHeader(req.Headers, "X-Device-Id") != stored.DeviceID || chatHeader(req.Headers, "X-Client-Platform-Version") == "" {
				t.Errorf("report missing device-report headers: %+v", req.Headers)
			}
			return makeRawJSONReply(http.StatusOK, nil, `{"code":0}`)
		case strings.HasSuffix(req.URL, sessionHeartbeatPath):
			seenHB = true
			if chatHeader(req.Headers, "X-Device-Id") != "" {
				t.Errorf("heartbeat must NOT send X-Device-Id")
			}
			return makeRawJSONReply(http.StatusOK, nil, `{"code":0,"data":{"next_heartbeat_seconds":3600}}`)
		case strings.HasSuffix(req.URL, sessionStatusPath):
			seenStatus = true
			if chatHeader(req.Headers, "X-Device-Id") != "" {
				t.Errorf("status must NOT send X-Device-Id")
			}
			return makeRawJSONReply(http.StatusUnauthorized, nil, `{"revoked":true,"reason":"session_revoked","title":"Logged out","content":"Signed in elsewhere"}`)
		}
		return makeRawJSONReply(http.StatusNotFound, nil, `{}`)
	}
	if err := s.reportSession(context.Background(), "aid-1", chosen, stored, "cb", call); err != nil {
		t.Fatal(err)
	}
	iv, err := s.heartbeatSession(context.Background(), "aid-1", chosen, stored, "cb", call)
	if err != nil || iv != time.Hour {
		t.Fatalf("heartbeat interval=%v err=%v", iv, err)
	}
	st, err := s.checkSessionStatus(context.Background(), "aid-1", chosen, stored, "cb", call)
	if err != nil || !st.Revoked || st.Reason != "session_revoked" {
		t.Fatalf("status=%+v err=%v", st, err)
	}
	if !seenReport || !seenHB || !seenStatus {
		t.Fatalf("missing session calls: report=%v hb=%v status=%v", seenReport, seenHB, seenStatus)
	}
}
