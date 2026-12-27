package workbuddy

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	defaultSynthesizedTitle = "New Session"
	synthesizedTitleMaxWord = 6
	synthesizedTitleMaxRune = 40
	titleMaxMessages        = 3
)

var titlePromptFragments = []string{
	"you name conversations so the user can find them later in a list of past sessions",
	"you generate a descriptive title for this conversation",
	"you decide whether the session title still matches the conversation",
	"reply with a title and nothing else",
	"reply with a title for it and nothing else",
	"generate a concise title",
	"generate a short title",
	"create a short title",
	"write a concise title",
	"suggest a title for this conversation",
	"summarize this conversation in a short title",
	"give this conversation a short title",
	"please write a 5-10 word title",
	"generate a title for this conversation",
}

func isTitleGenerationPayload(raw []byte) (bool, map[string]json.RawMessage) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return false, nil
	}
	var payload map[string]json.RawMessage
	if json.Unmarshal(trimmed, &payload) != nil || payload == nil {
		return false, nil
	}
	for _, field := range []string{"tools", "functions"} {
		if nonemptyChatValue(payload[field]) {
			return false, nil
		}
	}
	// Inspect messages (Chat/Claude) or input (Responses).
	var rows []map[string]json.RawMessage
	if rawMsgs := bytes.TrimSpace(payload["messages"]); len(rawMsgs) > 0 && rawMsgs[0] == '[' {
		if json.Unmarshal(rawMsgs, &rows) != nil {
			return false, nil
		}
	} else if rawInput := bytes.TrimSpace(payload["input"]); len(rawInput) > 0 && rawInput[0] == '[' {
		if json.Unmarshal(rawInput, &rows) != nil {
			return false, nil
		}
	} else {
		return false, nil
	}
	if len(rows) == 0 || len(rows) > titleMaxMessages {
		return false, nil
	}
	matched := false
	// Check top-level system (Anthropic) / instructions (Responses).
	for _, sysField := range []string{"system", "instructions"} {
		text := strings.ToLower(strings.TrimSpace(compatibilityContentText(payload[sysField])))
		if matchesTitlePrompt(text) {
			matched = true
		}
	}
	for _, row := range rows {
		role := strings.ToLower(strings.TrimSpace(compatibilityString(row["role"])))
		if role == "assistant" || role == "tool" || role == "function" {
			return false, nil
		}
		text := strings.ToLower(strings.TrimSpace(compatibilityContentText(row["content"])))
		if text == "" {
			continue
		}
		if matchesTitlePrompt(text) {
			matched = true
		}
	}
	if !matched {
		return false, nil
	}
	return true, payload
}

func matchesTitlePrompt(lowerText string) bool {
	if lowerText == "" {
		return false
	}
	for _, frag := range titlePromptFragments {
		if strings.Contains(lowerText, frag) {
			return true
		}
	}
	return false
}

func synthesizeTitleText(payload map[string]json.RawMessage) string {
	var rows []map[string]json.RawMessage
	if rawMsgs := bytes.TrimSpace(payload["messages"]); len(rawMsgs) > 0 && rawMsgs[0] == '[' {
		_ = json.Unmarshal(rawMsgs, &rows)
	} else if rawInput := bytes.TrimSpace(payload["input"]); len(rawInput) > 0 && rawInput[0] == '[' {
		_ = json.Unmarshal(rawInput, &rows)
	}
	userText := ""
	for _, row := range rows {
		if strings.ToLower(strings.TrimSpace(compatibilityString(row["role"]))) != "user" {
			continue
		}
		if candidate := strings.TrimSpace(compatibilityContentText(row["content"])); candidate != "" {
			userText = candidate
			break
		}
	}
	lowerUser := strings.ToLower(userText)
	if strings.HasPrefix(lowerUser, "generate a title for this conversation") {
		if idx := strings.Index(userText, "\n"); idx >= 0 {
			userText = strings.TrimSpace(userText[idx+1:])
		}
	}
	firstLine, _, _ := strings.Cut(userText, "\n")
	words := strings.Fields(firstLine)
	if len(words) > synthesizedTitleMaxWord {
		words = words[:synthesizedTitleMaxWord]
	}
	title := strings.Join(words, " ")
	if utf8.RuneCountInString(title) > synthesizedTitleMaxRune {
		title = string([]rune(title)[:synthesizedTitleMaxRune])
	}
	title = strings.Trim(title, "\"' \t\r\n.")
	if title == "" {
		return defaultSynthesizedTitle
	}
	return title
}

func shouldFallbackTitleError(err error) bool {
	if err == nil {
		return false
	}
	if wbErr, ok := err.(*Error); ok {
		if wbErr.Code == "request_cancelled" || wbErr.Code == "context_length_exceeded" || wbErr.Code == "invalid_request" {
			return false
		}
		return wbErr.HTTPStatus == http.StatusTooManyRequests ||
			wbErr.HTTPStatus >= 500 ||
			wbErr.HTTPStatus == http.StatusRequestTimeout ||
			wbErr.Code == "channel_rejected" ||
			wbErr.Code == "channel_breaker_open" ||
			wbErr.Code == "credit_below_threshold" ||
			wbErr.Code == "credit_package_exhausted" ||
			wbErr.Code == "first_event_timeout"
	}
	return true
}

func respondSynthesizedTitle(req executorRequest, streaming bool, call func(string, []byte) ([]byte, error), title string) (any, error) {
	var idBytes [8]byte
	_, _ = rand.Read(idBytes[:])
	id := hex.EncodeToString(idBytes[:])
	created := time.Now().Unix()
	completionTokens := utf8.RuneCountInString(title)
	format := req.Format
	if format == "" {
		format = "openai"
	}

	if !streaming {
		var payload []byte
		switch format {
		case "claude":
			payload, _ = json.Marshal(map[string]any{
				"id":          "msg_title_" + id,
				"type":        "message",
				"role":        "assistant",
				"model":       req.Model,
				"content":     []map[string]any{{"type": "text", "text": title}},
				"stop_reason": "end_turn",
				"usage":       map[string]int{"input_tokens": 0, "output_tokens": completionTokens},
			})
		case "openai-response":
			payload, _ = json.Marshal(map[string]any{
				"id":     "resp_title_" + id,
				"object": "response",
				"status": "completed",
				"model":  req.Model,
				"output": []map[string]any{{
					"id":      "msg_title_" + id,
					"type":    "message",
					"role":    "assistant",
					"status":  "completed",
					"content": []map[string]any{{"type": "output_text", "text": title, "annotations": []any{}}},
				}},
				"usage": map[string]int{"input_tokens": 0, "output_tokens": completionTokens, "total_tokens": completionTokens},
			})
		case "gemini":
			payload, _ = json.Marshal(map[string]any{
				"candidates": []map[string]any{{
					"index":        0,
					"finishReason": "STOP",
					"content":      map[string]any{"role": "model", "parts": []map[string]any{{"text": title}}},
				}},
				"usageMetadata": map[string]int{"promptTokenCount": 0, "candidatesTokenCount": completionTokens, "totalTokenCount": completionTokens},
			})
		default:
			payload, _ = json.Marshal(map[string]any{
				"id":      "chatcmpl-title-" + id,
				"object":  "chat.completion",
				"created": created,
				"model":   req.Model,
				"choices": []map[string]any{{
					"index":         0,
					"message":       map[string]any{"role": "assistant", "content": title},
					"finish_reason": "stop",
				}},
				"usage": map[string]int{"prompt_tokens": 0, "completion_tokens": completionTokens, "total_tokens": completionTokens},
			})
		}
		return ExecutorResponse{
			Payload: payload,
			Headers: map[string][]string{"Content-Type": {"application/json"}},
		}, nil
	}

	var frames [][]byte
	switch format {
	case "claude":
		start, _ := json.Marshal(map[string]any{"type": "message_start", "message": map[string]any{"id": "msg_title_" + id, "type": "message", "role": "assistant", "model": req.Model, "content": []any{}, "usage": map[string]int{"input_tokens": 0, "output_tokens": 0}}})
		bStart, _ := json.Marshal(map[string]any{"type": "content_block_start", "index": 0, "content_block": map[string]any{"type": "text", "text": ""}})
		bDelta, _ := json.Marshal(map[string]any{"type": "content_block_delta", "index": 0, "delta": map[string]any{"type": "text_delta", "text": title}})
		bStop, _ := json.Marshal(map[string]any{"type": "content_block_stop", "index": 0})
		mDelta, _ := json.Marshal(map[string]any{"type": "message_delta", "delta": map[string]any{"stop_reason": "end_turn"}, "usage": map[string]int{"output_tokens": completionTokens}})
		frames = [][]byte{
			append([]byte("event: message_start\ndata: "), append(start, '\n', '\n')...),
			append([]byte("event: content_block_start\ndata: "), append(bStart, '\n', '\n')...),
			append([]byte("event: content_block_delta\ndata: "), append(bDelta, '\n', '\n')...),
			append([]byte("event: content_block_stop\ndata: "), append(bStop, '\n', '\n')...),
			append([]byte("event: message_delta\ndata: "), append(mDelta, '\n', '\n')...),
			[]byte("event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"),
		}
	case "openai-response":
		completed, _ := json.Marshal(map[string]any{
			"type": "response.completed",
			"response": map[string]any{
				"id":     "resp_title_" + id,
				"object": "response",
				"status": "completed",
				"model":  req.Model,
				"output": []map[string]any{{"id": "msg_title_" + id, "type": "message", "role": "assistant", "status": "completed", "content": []map[string]any{{"type": "output_text", "text": title, "annotations": []any{}}}}},
				"usage":  map[string]int{"input_tokens": 0, "output_tokens": completionTokens, "total_tokens": completionTokens},
			},
		})
		delta, _ := json.Marshal(map[string]any{"type": "response.output_text.delta", "output_index": 0, "content_index": 0, "delta": title})
		frames = [][]byte{
			append([]byte("event: response.output_text.delta\ndata: "), append(delta, '\n', '\n')...),
			append([]byte("event: response.completed\ndata: "), append(completed, '\n', '\n')...),
		}
	case "gemini":
		chunk, _ := json.Marshal(map[string]any{
			"candidates":    []map[string]any{{"index": 0, "finishReason": "STOP", "content": map[string]any{"role": "model", "parts": []map[string]any{{"text": title}}}}},
			"usageMetadata": map[string]int{"promptTokenCount": 0, "candidatesTokenCount": completionTokens, "totalTokenCount": completionTokens},
		})
		frames = [][]byte{append([]byte("data: "), append(chunk, '\n', '\n')...)}
	default:
		c1, _ := json.Marshal(map[string]any{"id": "chatcmpl-title-" + id, "object": "chat.completion.chunk", "created": created, "model": req.Model, "choices": []map[string]any{{"index": 0, "delta": map[string]any{"role": "assistant", "content": title}, "finish_reason": nil}}})
		c2, _ := json.Marshal(map[string]any{"id": "chatcmpl-title-" + id, "object": "chat.completion.chunk", "created": created, "model": req.Model, "choices": []map[string]any{{"index": 0, "delta": map[string]any{}, "finish_reason": "stop"}}})
		frames = [][]byte{
			append([]byte("data: "), append(c1, '\n', '\n')...),
			append([]byte("data: "), append(c2, '\n', '\n')...),
			[]byte("data: [DONE]\n\n"),
		}
	}

	downstreamID := req.StreamID
	go func() {
		var emitErr error
		for _, frame := range frames {
			if err := hostRPC(call, "host.stream.emit", struct {
				StreamID string `json:"stream_id"`
				Payload  []byte `json:"payload"`
			}{downstreamID, frame}, nil); err != nil {
				emitErr = err
				break
			}
		}
		ref := streamReference{StreamID: downstreamID}
		if emitErr != nil {
			ref.Error = emitErr.Error()
		}
		_ = hostRPC(call, "host.stream.close", ref, nil)
	}()
	return executorStreamResponse{Headers: map[string][]string{"Content-Type": {"text/event-stream"}}}, nil
}
