package workbuddy

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"
)

func TestPrebufferFirstEventTimeoutUnblocksHungRead(t *testing.T) {
	reading := make(chan struct{})
	closed := make(chan struct{})
	var closeOnce sync.Once
	call := func(method string, raw []byte) ([]byte, error) {
		switch method {
		case "host.http.stream_read":
			select {
			case <-reading:
			default:
				close(reading)
			}
			<-closed
			return []byte(`{"ok":true,"result":{"payload":"","done":true}}`), nil
		case "host.http.stream_close":
			closeOnce.Do(func() { close(closed) })
			return []byte(`{"ok":true,"result":{}}`), nil
		case "host.log":
			return []byte(`{"ok":true,"result":{}}`), nil
		default:
			return nil, errors.New("unexpected callback")
		}
	}
	lease := &chatLease{call: call, upstream: "u-timeout", callbackID: "cb-fe"}
	_, err := prebufferFirstEvent(context.Background(), lease, 40*time.Millisecond, false)
	if err == nil || err.Code != "first_event_timeout" || err.HTTPStatus != 504 {
		t.Fatalf("expected 504 first_event_timeout, got: %+v", err)
	}
}

func TestPrebufferFirstEventClassifiesInStreamErrors(t *testing.T) {
	cases := []struct {
		name     string
		payload  string
		wantCode string
		wantUp   string
	}{
		{
			name:     "sse_6004",
			payload:  `event: error` + "\n" + `data: {"code":6004,"msg":"limit"}` + "\n\n",
			wantCode: "transient_rate_limit",
			wantUp:   "6004",
		},
		{
			name:     "json_14003",
			payload:  `data: {"code":14003,"msg":"saturated"}` + "\n\n",
			wantCode: "transient_rate_limit",
			wantUp:   "14003",
		},
		{
			name:     "json_14018",
			payload:  `data: {"error":{"code":"14018","message":"credits exhausted"}}` + "\n\n",
			wantCode: "credit_package_exhausted",
			wantUp:   "14018",
		},
		{
			name:     "empty_eof",
			payload:  ": keepalive\n\n",
			wantCode: "upstream_stream_incomplete",
			wantUp:   "",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			readDone := false
			call := func(method string, raw []byte) ([]byte, error) {
				if method == "host.http.stream_read" {
					if readDone {
						return []byte(`{"ok":true,"result":{"done":true}}`), nil
					}
					readDone = true
					return json.Marshal(map[string]any{"ok": true, "result": map[string]any{"payload": []byte(tc.payload), "done": true}})
				}
				return []byte(`{"ok":true,"result":{}}`), nil
			}
			lease := &chatLease{call: call, upstream: "u-err", callbackID: "cb-fe"}
			_, err := prebufferFirstEvent(context.Background(), lease, time.Second, false)
			if err == nil || err.Code != tc.wantCode || err.UpstreamCode != tc.wantUp {
				t.Fatalf("got err=%+v, want code=%s upstream=%s", err, tc.wantCode, tc.wantUp)
			}
		})
	}
}

func TestPrebufferFirstEventReplaysPreludeAndEffectiveDelta(t *testing.T) {
	chunks := []struct {
		payload string
		done    bool
	}{
		{": ping\n\n", false},
		{`data: {"id":"c1","choices":[{"index":0,"delta":{"role":"assistant"}}]}` + "\n\n", false},
		{`data: {"id":"c1","choices":[{"index":0,"delta":{"content":"hi"}}]}` + "\n\n", false},
		{`data: {"id":"c1","choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}` + "\n\ndata: [DONE]\n\n", true},
	}
	idx := 0
	call := func(method string, raw []byte) ([]byte, error) {
		if method == "host.http.stream_read" {
			c := chunks[idx]
			idx++
			return json.Marshal(map[string]any{"ok": true, "result": map[string]any{"payload": []byte(c.payload), "done": c.done}})
		}
		return []byte(`{"ok":true,"result":{}}`), nil
	}
	lease := &chatLease{call: call, upstream: "u-ok", callbackID: "cb-fe"}
	replay, err := prebufferFirstEvent(context.Background(), lease, time.Second, false)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	out, consumeErr := consumeChatStream(replay, "wb/test", nil, nil)
	if consumeErr != nil {
		t.Fatalf("consumeChatStream failed: %v", consumeErr)
	}
	var doc map[string]any
	if err := json.Unmarshal(out, &doc); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	choices := doc["choices"].([]any)
	msg := choices[0].(map[string]any)["message"].(map[string]any)
	if msg["content"] != "hi" {
		t.Fatalf("expected content 'hi', got %v", msg["content"])
	}
}
