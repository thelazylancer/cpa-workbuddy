package workbuddy

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"sync"
	"sync/atomic"
	"time"
)

const (
	maxPrebufferBytes  = 1 << 20
	maxPrebufferEvents = 256
)

type prebufferChunk struct {
	payload []byte
	done    bool
}

// prebufferFirstEvent synchronously reads upstream SSE chunks until the first
// effective output event arrives (or timeout / error / premature EOF occurs).
// On success, it returns a replay reader yielding all buffered chunks before
// continuing from lease.read(ctx). Nothing is committed downstream until this
// function returns nil, allowing seamless per-account fallback or CPA failover
// on 200-then-error, empty streams, and hung first-token responses.
func prebufferFirstEvent(ctx context.Context, lease *chatLease, timeout time.Duration, messages bool, respHeaders ...map[string][]string) (func() ([]byte, bool, error), *Error) {
	var headers map[string][]string
	if len(respHeaders) > 0 {
		headers = respHeaders[0]
	}
	var (
		mu        sync.Mutex
		committed bool
		timedOut  atomic.Bool
		timer     *time.Timer
	)
	if timeout > 0 {
		timer = time.AfterFunc(timeout, func() {
			mu.Lock()
			if committed {
				mu.Unlock()
				return
			}
			timedOut.Store(true)
			mu.Unlock()
			if err := lease.closeUpstream(); err != nil {
				lease.reportCleanup("upstream", err)
			}
		})
	}
	commit := func() bool {
		if timer == nil {
			return !timedOut.Load()
		}
		mu.Lock()
		defer mu.Unlock()
		if timedOut.Load() {
			return false
		}
		committed = true
		timer.Stop()
		return true
	}
	cancelTimer := func() {
		if timer == nil {
			return
		}
		mu.Lock()
		committed = true
		timer.Stop()
		mu.Unlock()
	}

	var (
		chunks     []prebufferChunk
		totalBytes int
		eventCount int
		decoder    eventStreamDecoder
		found      bool
		streamErr  *Error
		filterDet  contentFilterDetector
	)

	process := func(event streamEvent) (bool, error) {
		eventCount++
		if !event.hasData {
			if event.name == "error" {
				streamErr = failure("upstream_stream_error", "WorkBuddy response stream failed", http.StatusBadGateway)
				return true, streamErr
			}
			if eventCount > maxPrebufferEvents {
				streamErr = failure("upstream_stream_malformed", "WorkBuddy stream prelude exceeded event limit", http.StatusBadGateway)
				return true, streamErr
			}
			return false, nil
		}
		if event.name == "error" {
			streamErr = classifyStreamErrorPayloadWithHeaders(event.data, headers)
			return true, streamErr
		}
		parts := splitSSEJSONObjects(event.data)
		for _, part := range parts {
			if !messages {
				var chunk map[string]json.RawMessage
				trimmed := bytes.TrimSpace(part)
				if len(trimmed) > 0 && trimmed[0] == '{' && json.Unmarshal(trimmed, &chunk) == nil && chunk != nil {
					filterDet.feedChunk(chunk)
					if filterDet.retrySafe() {
						streamErr = failure("content_filter_refusal", "WorkBuddy returned a pure content-filter refusal", http.StatusBadGateway)
						return true, streamErr
					}
					if filterDet.shouldHoldPrefix() {
						if eventCount > maxPrebufferEvents {
							found = true
							return true, nil
						}
						continue
					}
				}
			}
			if isEffectiveSSEEventWithHeaders(part, messages, headers, &streamErr) {
				found = true
				return true, nil
			}
			if streamErr != nil {
				return true, streamErr
			}
		}
		if eventCount > maxPrebufferEvents {
			streamErr = failure("upstream_stream_malformed", "WorkBuddy stream prelude exceeded event limit", http.StatusBadGateway)
			return true, streamErr
		}
		return false, nil
	}

	tooLarge := func() error {
		return failure("upstream_stream_too_large", "WorkBuddy stream prelude exceeded the response limit", http.StatusBadGateway)
	}

	for !found && streamErr == nil {
		payload, done, readErr := lease.read(ctx)
		if timedOut.Load() {
			return nil, failure("first_event_timeout", "WorkBuddy upstream first output timed out", http.StatusGatewayTimeout)
		}
		if readErr != nil {
			cancelTimer()
			if wbErr, ok := readErr.(*Error); ok {
				return nil, wbErr
			}
			return nil, failure("upstream_stream_failed", "WorkBuddy response stream failed", http.StatusBadGateway)
		}
		if len(payload) > 0 {
			totalBytes += len(payload)
			if totalBytes > maxPrebufferBytes {
				cancelTimer()
				return nil, failure("upstream_stream_too_large", "WorkBuddy stream prelude exceeded the response limit", http.StatusBadGateway)
			}
			chunks = append(chunks, prebufferChunk{payload: bytes.Clone(payload), done: done})
			_, feedErr := decoder.feed(payload, process, tooLarge)
			if feedErr != nil && streamErr == nil {
				if wbErr, ok := feedErr.(*Error); ok {
					streamErr = wbErr
				} else {
					streamErr = failure("upstream_stream_malformed", "WorkBuddy returned an invalid response stream", http.StatusBadGateway)
				}
			}
		} else if done {
			chunks = append(chunks, prebufferChunk{done: true})
		}
		if found || streamErr != nil {
			break
		}
		if done {
			cancelTimer()
			return nil, failure("upstream_stream_incomplete", "WorkBuddy stream ended before producing output", http.StatusBadGateway)
		}
	}

	if streamErr != nil {
		cancelTimer()
		return nil, streamErr
	}
	if !commit() {
		return nil, failure("first_event_timeout", "WorkBuddy upstream first output timed out", http.StatusGatewayTimeout)
	}

	var replayMu sync.Mutex
	idx := 0
	return func() ([]byte, bool, error) {
		replayMu.Lock()
		if idx < len(chunks) {
			c := chunks[idx]
			idx++
			replayMu.Unlock()
			return c.payload, c.done, nil
		}
		replayMu.Unlock()
		return lease.read(ctx)
	}, nil
}

func classifyStreamErrorPayload(data []byte) *Error {
	return classifyStreamErrorPayloadWithHeaders(data, nil)
}

func classifyStreamErrorPayloadWithHeaders(data []byte, headers map[string][]string) *Error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) > 0 && trimmed[0] == '{' {
		detail := readUpstreamFailure(trimmed)
		status := http.StatusBadGateway
		switch {
		case detail.has("11140"):
			status = http.StatusForbidden
		case detail.has("14018"), detail.has("11128"), detail.has("11-128"), detail.has("content_blocked"), detail.has("channel_check_rejected"):
			status = http.StatusBadRequest
		case detail.has("429"), detail.has("6004"), detail.has("6020"), detail.has("6021"), detail.has("6022"), detail.has("6023"), detail.has("14003"), detail.has("14024"):
			status = http.StatusTooManyRequests
		}
		wbErr := chatHTTPFailure(status, headers, trimmed)
		if wbErr.Code == "upstream_http_failed" {
			wbErr.Code = "upstream_stream_error"
		}
		return wbErr
	}
	return failure("upstream_stream_error", "WorkBuddy response stream failed", http.StatusBadGateway)
}

func isMixedSuccessChunk(chunk map[string]json.RawMessage) bool {
	if rawOK, ok := chunk["success"]; ok {
		var success bool
		if json.Unmarshal(rawOK, &success) == nil && success {
			return true
		}
	}
	if rawChoices, ok := chunk["choices"]; ok {
		var choices []json.RawMessage
		if json.Unmarshal(rawChoices, &choices) == nil && len(choices) > 0 {
			return true
		}
	}
	return false
}

func isEffectiveSSEEvent(data []byte, messages bool, errOut **Error) bool {
	return isEffectiveSSEEventWithHeaders(data, messages, nil, errOut)
}

func isEffectiveSSEEventWithHeaders(data []byte, messages bool, headers map[string][]string, errOut **Error) bool {
	payload := bytes.TrimSpace(data)
	if len(payload) == 0 {
		return false
	}
	if !messages && bytes.Equal(payload, []byte("[DONE]")) {
		return true
	}
	var chunk map[string]json.RawMessage
	if json.Unmarshal(payload, &chunk) != nil || chunk == nil {
		return false
	}
	if chatHasJSONValue(chunk["error"]) || (chatHasErrorCode(chunk["code"]) && !isMixedSuccessChunk(chunk)) {
		*errOut = classifyStreamErrorPayloadWithHeaders(payload, headers)
		return false
	}
	if messages {
		var kind string
		if json.Unmarshal(chunk["type"], &kind) != nil {
			return false
		}
		if kind == "error" {
			*errOut = classifyStreamErrorPayloadWithHeaders(payload, headers)
			return false
		}
		switch kind {
		case "content_block_delta":
			delta, ok := messagesObject(chunk["delta"])
			if !ok {
				return false
			}
			for _, field := range []string{"text", "thinking", "partial_json", "signature"} {
				if text, ok := messagesText(delta[field]); ok && text != "" {
					return true
				}
			}
			return false
		case "content_block_start":
			block, ok := messagesObject(chunk["content_block"])
			if !ok {
				return false
			}
			var blockKind string
			if json.Unmarshal(block["type"], &blockKind) != nil {
				return false
			}
			if blockKind == "tool_use" || blockKind == "redacted_thinking" {
				return true
			}
			if text, ok := messagesText(block["text"]); ok && text != "" {
				return true
			}
			if text, ok := messagesText(block["thinking"]); ok && text != "" {
				return true
			}
			return false
		case "message_delta":
			delta, ok := messagesObject(chunk["delta"])
			return ok && chatHasJSONValue(delta["stop_reason"])
		case "message_stop":
			return true
		default:
			return false
		}
	}
	var rawChoices []json.RawMessage
	if raw, ok := chunk["choices"]; !ok || json.Unmarshal(raw, &rawChoices) != nil {
		return false
	}
	for _, rawChoice := range rawChoices {
		var choice map[string]json.RawMessage
		if json.Unmarshal(rawChoice, &choice) != nil || choice == nil {
			continue
		}
		if chatHasFinishReason(choice["finish_reason"]) {
			return true
		}
		var delta map[string]json.RawMessage
		if raw := choice["delta"]; chatHasJSONValue(raw) && json.Unmarshal(raw, &delta) == nil && delta != nil {
			for _, key := range []string{"content", "reasoning", "reasoning_content", "refusal"} {
				var text string
				if raw := delta[key]; chatHasJSONValue(raw) && json.Unmarshal(raw, &text) == nil && text != "" {
					return true
				}
			}
			if raw := delta["tool_calls"]; chatHasJSONValue(raw) && !bytes.Equal(bytes.TrimSpace(raw), []byte("[]")) {
				return true
			}
			if raw := delta["reasoning_details"]; chatHasJSONValue(raw) && !bytes.Equal(bytes.TrimSpace(raw), []byte("[]")) {
				return true
			}
		}
	}
	return false
}
