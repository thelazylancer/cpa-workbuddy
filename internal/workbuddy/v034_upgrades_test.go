package workbuddy

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"
)

func TestV034SessionDeadCircuitBreaker(t *testing.T) {
	g := newSessionDeadGate()
	now := time.Now()
	if opened, _ := g.recordHit("workbuddy-ai", "acct-1", now); opened {
		t.Fatal("single 12153 must not open circuit breaker")
	}
	if err := g.check("workbuddy-ai", now); err != nil {
		t.Fatalf("circuit should still be closed: %v", err)
	}
	// Same account hitting again does not count as 2 distinct accounts.
	if opened, _ := g.recordHit("workbuddy-ai", "acct-1", now.Add(5*time.Second)); opened {
		t.Fatal("repeated 12153 on same account must not open breaker")
	}
	// Second distinct account within 60s opens 2m breaker.
	opened, pause := g.recordHit("workbuddy-ai", "acct-2", now.Add(10*time.Second))
	if !opened || pause != sessionDeadPause {
		t.Fatalf("expected breaker to open for %v, got opened=%v pause=%v", sessionDeadPause, opened, pause)
	}
	if err := g.check("workbuddy-ai", now.Add(20*time.Second)); err == nil || err.Code != "session_dead_circuit_open" || err.HTTPStatus != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 session_dead_circuit_open, got %+v", err)
	}
	// Other site unaffected.
	if err := g.check("workbuddy", now.Add(20*time.Second)); err != nil {
		t.Fatalf("other site must remain open: %v", err)
	}
	// Success clears breaker immediately.
	g.recordSuccess("workbuddy-ai")
	if err := g.check("workbuddy-ai", now.Add(20*time.Second)); err != nil {
		t.Fatalf("success must clear breaker: %v", err)
	}
}

func TestV034EmbeddedMessageJSONUnwrapAndSanitizeLogError(t *testing.T) {
	body := []byte(`{"error":{"message":"{\"code\":\"14003\",\"msg\":\"Model busy.\",\"retry_after\":60}"}}`)
	f := readUpstreamFailure(body)
	if !f.has("14003") || f.retryAfter != "60" {
		t.Fatalf("expected embedded 14003 and retry_after=60, got %+v", f)
	}
	httpErr := chatHTTPFailure(http.StatusTooManyRequests, nil, body)
	if httpErr.UpstreamCode != "14003" || httpErr.RetryAfter != "60" {
		t.Fatalf("expected chatHTTPFailure to propagate 14003/60, got %+v", httpErr)
	}

	// Multiline + whitespace collapse & UTF-8 rune-boundary truncation.
	raw := "<html>\n  line1\r\n\t  line2 " + strings.Repeat("中", 200)
	cleaned := sanitizeLogError(raw)
	if strings.ContainsAny(cleaned, "\r\n\t") || strings.Contains(cleaned, "  ") {
		t.Fatalf("sanitizeLogError did not collapse whitespace: %q", cleaned)
	}
	if len(cleaned) > 400 || !utf8.ValidString(cleaned) {
		t.Fatalf("sanitizeLogError produced invalid UTF-8 or >400 bytes: len=%d valid=%v", len(cleaned), utf8.ValidString(cleaned))
	}
}

func TestV034LargePayloadEdgeResetProbe(t *testing.T) {
	if !isEdgeResetTransportErr(errors.New("read tcp: connection reset by peer")) {
		t.Fatal("expected connection reset to match")
	}
	if !isEdgeResetTransportErr(errors.New("Post https://x: EOF")) {
		t.Fatal("expected EOF to match")
	}
	if isEdgeResetTransportErr(errors.New("context deadline exceeded")) {
		t.Fatal("timeout must not match edge reset")
	}

	s := New()
	defer s.Close()
	auth := makeTestCred(t, "workbuddy-ai", "u-big", "")
	var probed atomic.Bool
	call := func(method string, raw []byte) ([]byte, error) {
		if method == "host.http.do" {
			probed.Store(true)
			return json.Marshal(map[string]any{
				"ok": true,
				"result": map[string]any{
					"StatusCode": http.StatusUnauthorized,
					"Headers":    map[string][]string{"WWW-Authenticate": {`Bearer error="invalid_token"`}},
					"Body":       []byte(`{"error":"invalid_token"}`),
				},
			})
		}
		return nil, nil
	}
	probeErr := s.probeHiddenAuthOnLargeReset(context.Background(), executorRequest{
		AuthID: auth.ID, AuthProvider: provider, StorageJSON: auth.StorageJSON, Metadata: auth.Metadata,
	}, call)
	if !probed.Load() || probeErr == nil || probeErr.HTTPStatus != http.StatusUnauthorized {
		t.Fatalf("expected 401 from hidden auth probe, probed=%v err=%+v", probed.Load(), probeErr)
	}
}

func TestV034RefreshUncertainGuardAndConnectionClose(t *testing.T) {
	s := New()
	defer s.Close()
	auth := makeTestCred(t, "workbuddy", "u-unc", "")
	var sawConnClose atomic.Bool
	var calls atomic.Int32
	call := func(method string, raw []byte) ([]byte, error) {
		if method == "host.http.do" {
			var req hostRequest
			_ = json.Unmarshal(raw, &req)
			if strings.EqualFold(chatHeader(req.Headers, "Connection"), "close") {
				sawConnClose.Store(true)
			}
			calls.Add(1)
			return json.Marshal(map[string]any{
				"ok": true,
				"result": map[string]any{
					"StatusCode": http.StatusBadGateway,
					"Headers":    map[string][]string{},
					"Body":       []byte(`{}`),
				},
			})
		}
		return []byte(`{"ok":true,"result":{}}`), nil
	}
	if _, err := s.renew(context.Background(), auth, "cb", call); err == nil {
		t.Fatal("expected 502 error")
	}
	if !sawConnClose.Load() {
		t.Fatal("refresh request must send Connection: close")
	}
	_, err2 := s.renew(context.Background(), auth, "cb", call)
	var wbErr *Error
	if !errors.As(err2, &wbErr) || wbErr.Code != "refresh_uncertain" {
		t.Fatalf("expected refresh_uncertain on second attempt, got %+v", err2)
	}
	if calls.Load() != 1 {
		t.Fatalf("must not replay uncertain refresh token, calls=%d", calls.Load())
	}
}

func TestV034EffectiveCycleUsedAndCompactToolID(t *testing.T) {
	// Remain already excludes frozen: total=100, used=20, remain=70, frozen=10 -> effective used = 30.
	if got := effectiveCycleUsed(100, 20, 70, 10); got != 30 {
		t.Fatalf("expected 30 when remain excludes frozen, got %v", got)
	}
	// Remain does NOT exclude frozen: total=100, used=20, remain=80, frozen=10 -> effective used = 30.
	if got := effectiveCycleUsed(100, 20, 80, 10); got != 30 {
		t.Fatalf("expected 30 when remain includes frozen, got %v", got)
	}
	// Compact >64-char tool call IDs deterministically and keep short IDs unchanged.
	short := "call_short_123"
	if compactLongToolCallID(short) != short {
		t.Fatal("short tool ID must be unchanged")
	}
	longID := "call_" + strings.Repeat("a", 80)
	c1 := compactLongToolCallID(longID)
	c2 := compactLongToolCallID(longID)
	if len(c1) > 64 || c1 != c2 || !strings.HasPrefix(c1, "call_") {
		t.Fatalf("unexpected compacted tool ID: %q (len=%d)", c1, len(c1))
	}
	msgs := []chatMessage{
		{role: "assistant", fields: map[string]json.RawMessage{
			"tool_calls": json.RawMessage(`[{"id":"` + longID + `","type":"function","function":{"name":"f","arguments":"{}"}}]`),
		}},
		{role: "tool", fields: map[string]json.RawMessage{
			"tool_call_id": json.RawMessage(`"` + longID + `"`),
		}},
	}
	if err := repairMissingToolCallIDs(msgs); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(msgs[0].fields["tool_calls"]), c1) || !strings.Contains(string(msgs[1].fields["tool_call_id"]), c1) {
		t.Fatalf("tool call IDs not consistently compacted: %s / %s", msgs[0].fields["tool_calls"], msgs[1].fields["tool_call_id"])
	}
}
