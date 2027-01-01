package workbuddy

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestBadImageDetectionAndParamParsing(t *testing.T) {
	plain := `{"error":{"message":"unsupported_image_format at messages[2].content[1]","type":"invalid_request_error"}}`
	if !isBadImageFormat([]byte(plain)) {
		t.Fatal("expected plain bad image error to match")
	}
	m, c, ok := parseBadImageParam(plain)
	if !ok || m != 2 || c != 1 {
		t.Fatalf("parseBadImageParam plain = (%d,%d,%v), want (2,1,true)", m, c, ok)
	}

	// 3-layer nested error envelope.
	inner, _ := json.Marshal(map[string]any{
		"error": map[string]any{"message": "Invalid image: unsupported_image_format (messages[0].content[1])"},
	})
	mid, _ := json.Marshal(map[string]any{
		"error": map[string]any{"message": string(inner)},
	})
	outer, _ := json.Marshal(map[string]any{
		"error": map[string]any{"message": string(mid)},
	})
	if !isBadImageFormat(outer) {
		t.Fatal("expected 3-layer nested bad image error to match")
	}
	m, c, ok = parseBadImageParam(string(outer))
	if !ok || m != 0 || c != 1 {
		t.Fatalf("parseBadImageParam nested = (%d,%d,%v), want (0,1,true)", m, c, ok)
	}

	if isBadImageFormat([]byte(`{"error":{"message":"rate limit exceeded"}}`)) {
		t.Fatal("unrelated error must not match")
	}
}

func TestStripBadImagePartVariants(t *testing.T) {
	// 1. 0-based stripping preserves sibling text and image bytes + top-level fields.
	req := `{"model":"gpt-x","messages":[{"role":"user","content":[{"type":"text","text":"hi"},{"type":"image_url","image_url":{"url":"data:image/png;base64,BAD"}},{"type":"image_url","image_url":{"url":"data:image/png;base64,GOOD"}}]}]}`
	errBody := `{"error":{"message":"unsupported_image_format at messages[0].content[1]"}}`
	out, ok := stripBadImagePart([]byte(req), errBody)
	if !ok {
		t.Fatal("expected 0-based strip to succeed")
	}
	if strings.Contains(string(out), "BAD") || !strings.Contains(string(out), "GOOD") || !strings.Contains(string(out), `"hi"`) {
		t.Fatalf("unexpected stripped output: %s", out)
	}
	if !strings.HasPrefix(string(out), `{"model":"gpt-x","messages":`) {
		t.Fatalf("expected top-level field prefix preserved: %s", out)
	}

	// 2. 1-based index fallback (messages[1].content[2] -> 0-based 0,1).
	err1Based := `{"error":{"message":"unsupported_image_format at messages[1].content[2]"}}`
	out, ok = stripBadImagePart([]byte(req), err1Based)
	if !ok || strings.Contains(string(out), "BAD") || !strings.Contains(string(out), "GOOD") {
		t.Fatalf("expected 1-based strip to remove BAD and keep GOOD: ok=%v out=%s", ok, out)
	}

	// 3. Sole image part replaced with placeholder text.
	soleReq := `{"messages":[{"role":"user","content":[{"type":"image_url","image_url":{"url":"data:image/png;base64,BAD"}}]}]}`
	soleErr := `{"error":{"message":"unsupported_image_format at messages[0].content[0]"}}`
	out, ok = stripBadImagePart([]byte(soleReq), soleErr)
	if !ok || !strings.Contains(string(out), `[{"type":"text","text":"(image removed)"}]`) {
		t.Fatalf("expected placeholder replacement, ok=%v out=%s", ok, out)
	}

	// 4. Non-image index rejected, falls back to first image part.
	nonImgErr := `{"error":{"message":"unsupported_image_format at messages[0].content[0]"}}`
	out, ok = stripBadImagePart([]byte(req), nonImgErr)
	if !ok || !strings.Contains(string(out), `"hi"`) || strings.Contains(string(out), "BAD") || !strings.Contains(string(out), "GOOD") {
		t.Fatalf("expected non-image index to fall back to first image part: ok=%v out=%s", ok, out)
	}

	// 5. No image present returns false.
	noImg := `{"messages":[{"role":"user","content":[{"type":"text","text":"only text"}]}]}`
	if _, ok := stripBadImagePart([]byte(noImg), nonImgErr); ok {
		t.Fatal("expected false when no image part exists")
	}

	// 6. Anthropic type:"image" part supported.
	anthReq := `{"messages":[{"role":"user","content":[{"type":"text","text":"desc"},{"type":"image","source":{"type":"base64","data":"BAD"}}]}]}`
	anthErr := `{"error":{"message":"unsupported_image_format at messages[0].content[1]"}}`
	out, ok = stripBadImagePart([]byte(anthReq), anthErr)
	if !ok || strings.Contains(string(out), "BAD") || !strings.Contains(string(out), `"desc"`) {
		t.Fatalf("expected anthropic image strip: ok=%v out=%s", ok, out)
	}
}

func gunzipTestBody(t *testing.T, compressed []byte) []byte {
	t.Helper()
	gr, err := gzip.NewReader(bytes.NewReader(compressed))
	if err != nil {
		t.Fatalf("gzip reader: %v", err)
	}
	defer gr.Close()
	data, err := io.ReadAll(gr)
	if err != nil {
		t.Fatalf("gzip read: %v", err)
	}
	return data
}

func TestRunPreparedChatStripsBadImageWithGzipAndRetriesSameAccount(t *testing.T) {
	s := New()
	defer s.Close()

	origMsgs := json.RawMessage(`[{"role":"user","content":[{"type":"text","text":"keep"},{"type":"image_url","image_url":{"url":"data:image/png;base64,BAD"}},{"type":"image_url","image_url":{"url":"data:image/png;base64,GOOD"}}]}]`)
	prepared := preparedChat{
		upstreamModel: "gpt-test",
		body: map[string]json.RawMessage{
			"model":    json.RawMessage(`"gpt-test"`),
			"messages": origMsgs,
		},
		request: hostRequest{
			Method:  http.MethodPost,
			URL:     "https://workbuddy.invalid/v2/chat/completions",
			Headers: map[string][]string{"Content-Type": {"application/json"}},
		},
	}
	if err := prepared.encodeBody(); err != nil {
		t.Fatalf("encodeBody: %v", err)
	}
	if len(prepared.request.Headers["Content-Encoding"]) == 0 || prepared.request.Headers["Content-Encoding"][0] != "gzip" {
		t.Fatalf("expected gzip Content-Encoding, got %v", prepared.request.Headers["Content-Encoding"])
	}

	nestedErr, _ := json.Marshal(map[string]any{
		"error": map[string]any{"message": "unsupported_image_format at messages[0].content[1]"},
	})
	outerErr, _ := json.Marshal(map[string]any{
		"error": map[string]any{"message": string(nestedErr)},
	})

	var sentBodies []string
	var readDone bool
	var curPayload []byte
	attempts := 0
	call := func(method string, raw []byte) ([]byte, error) {
		switch method {
		case "host.http.do_stream":
			var req hostRequest
			if err := json.Unmarshal(raw, &req); err != nil {
				return nil, err
			}
			sentBodies = append(sentBodies, string(gunzipTestBody(t, req.Body)))
			attempts++
			readDone = false
			if attempts == 1 {
				curPayload = outerErr
				return json.Marshal(map[string]any{"ok": true, "result": map[string]any{"status_code": 400, "stream_id": "s1"}})
			}
			curPayload = []byte("data: {\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"OK\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n")
			return json.Marshal(map[string]any{"ok": true, "result": map[string]any{"status_code": 200, "stream_id": "s2"}})
		case "host.http.stream_read":
			if readDone {
				return []byte(`{"ok":true,"result":{"done":true}}`), nil
			}
			readDone = true
			return json.Marshal(map[string]any{"ok": true, "result": map[string]any{"payload": curPayload, "done": true}})
		case "host.http.stream_close", "host.log":
			return []byte(`{"ok":true,"result":{}}`), nil
		default:
			t.Fatalf("unexpected callback %s", method)
			return nil, nil
		}
	}

	req := executorRequest{AuthID: "auth-1", Model: "wb-ai/gpt-test", HostCallbackID: "cb-1"}
	_, err, advance := s.runPreparedChat(context.Background(), req, false, call, prepared, func() {}, false, false)
	if err != nil || advance {
		t.Fatalf("expected retry to succeed on same account, err=%v advance=%v", err, advance)
	}
	if len(sentBodies) != 2 {
		t.Fatalf("sentBodies len = %d, want 2", len(sentBodies))
	}
	if !strings.Contains(sentBodies[0], "BAD") {
		t.Fatalf("first attempt should contain BAD image: %s", sentBodies[0])
	}
	if strings.Contains(sentBodies[1], "BAD") || !strings.Contains(sentBodies[1], "GOOD") || !strings.Contains(sentBodies[1], `"keep"`) {
		t.Fatalf("second attempt should strip BAD and preserve GOOD+keep: %s", sentBodies[1])
	}
	if cds := s.modelCooldownsFor("auth-1"); len(cds) != 0 {
		t.Fatalf("expected no model cooldown after bad-image retry, got %+v", cds)
	}
}

func TestRunPreparedChatCapsBadImageRetries(t *testing.T) {
	s := New()
	defer s.Close()

	prepared := preparedChat{
		upstreamModel: "gpt-test",
		body: map[string]json.RawMessage{
			"model": json.RawMessage(`"gpt-test"`),
			"messages": json.RawMessage(`[{"role":"user","content":[
				{"type":"image_url","image_url":{"url":"data:image/png;base64,I1"}},
				{"type":"image_url","image_url":{"url":"data:image/png;base64,I2"}},
				{"type":"image_url","image_url":{"url":"data:image/png;base64,I3"}},
				{"type":"image_url","image_url":{"url":"data:image/png;base64,I4"}}
			]}]`),
		},
		request: hostRequest{
			Method:  http.MethodPost,
			URL:     "https://workbuddy.invalid/v2/chat/completions",
			Headers: map[string][]string{"Content-Type": {"application/json"}},
		},
	}
	if err := prepared.encodeBody(); err != nil {
		t.Fatalf("encodeBody: %v", err)
	}

	errPayload := []byte(`{"error":{"message":"unsupported_image_format at messages[0].content[0]"}}`)
	attempts := 0
	readDone := false
	call := func(method string, raw []byte) ([]byte, error) {
		switch method {
		case "host.http.do_stream":
			attempts++
			readDone = false
			return json.Marshal(map[string]any{"ok": true, "result": map[string]any{"status_code": 400, "stream_id": "s"}})
		case "host.http.stream_read":
			if readDone {
				return []byte(`{"ok":true,"result":{"done":true}}`), nil
			}
			readDone = true
			return json.Marshal(map[string]any{"ok": true, "result": map[string]any{"payload": errPayload, "done": true}})
		case "host.http.stream_close", "host.log":
			return []byte(`{"ok":true,"result":{}}`), nil
		default:
			t.Fatalf("unexpected callback %s", method)
			return nil, nil
		}
	}

	req := executorRequest{AuthID: "auth-cap", Model: "wb-ai/gpt-test", HostCallbackID: "cb-cap"}
	_, err, _ := s.runPreparedChat(context.Background(), req, false, call, prepared, func() {}, false, false)
	if err == nil {
		t.Fatal("expected error after exhausting bad-image retries")
	}
	if attempts != 4 {
		t.Fatalf("attempts = %d, want 4 (1 initial + 3 retries)", attempts)
	}
}
