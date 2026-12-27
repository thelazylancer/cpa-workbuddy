package workbuddy

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"maps"
	"net/http"
	"strings"
	"unicode/utf8"
)

const (
	maxResumePartialBytes = 512 << 10
	maxResumeOverlapRunes = 200
	resumeInstruction     = "Continue exactly where you stopped. Do not repeat anything already written."
	reasoningResumePrefix = "The previous response was interrupted after the following reasoning. Continue the task without repeating this reasoning and provide the final answer:\n\n"
)

type streamResumeTracker struct {
	responseID      string
	created         json.RawMessage
	text            strings.Builder
	reasoning       strings.Builder
	toolSeen        bool
	partialTooLarge bool
	finished        bool
}

func (t *streamResumeTracker) observeFrame(frame []byte) {
	var dec eventStreamDecoder
	_, _ = dec.feed(frame, func(event streamEvent) (bool, error) {
		if !event.hasData {
			return false, nil
		}
		data := bytes.TrimSpace(event.data)
		if bytes.Equal(data, []byte("[DONE]")) {
			t.finished = true
			return false, nil
		}
		var chunk map[string]json.RawMessage
		if json.Unmarshal(data, &chunk) != nil || chunk == nil {
			return false, nil
		}
		if t.responseID == "" {
			t.responseID = compatibilityString(chunk["id"])
		}
		if len(t.created) == 0 && chatHasJSONValue(chunk["created"]) {
			t.created = bytes.Clone(chunk["created"])
		}
		var choices []map[string]json.RawMessage
		if json.Unmarshal(chunk["choices"], &choices) != nil {
			return false, nil
		}
		if len(choices) > 1 {
			t.partialTooLarge = true
			return false, nil
		}
		if len(choices) == 1 {
			if chatHasFinishReason(choices[0]["finish_reason"]) {
				t.finished = true
			}
			var delta map[string]json.RawMessage
			if json.Unmarshal(choices[0]["delta"], &delta) == nil && delta != nil {
				if raw := delta["tool_calls"]; chatHasJSONValue(raw) && !bytes.Equal(bytes.TrimSpace(raw), []byte("[]")) {
					t.toolSeen = true
				}
				for _, key := range []string{"content"} {
					text := compatibilityString(delta[key])
					if len(text) > maxResumePartialBytes-t.text.Len() {
						t.partialTooLarge = true
					} else {
						t.text.WriteString(text)
					}
				}
				for _, key := range []string{"reasoning_content", "reasoning"} {
					text := compatibilityString(delta[key])
					if len(text) > maxResumePartialBytes-t.reasoning.Len() {
						t.partialTooLarge = true
					} else {
						t.reasoning.WriteString(text)
					}
				}
			}
		}
		return false, nil
	}, func() error { return nil })
}

func (t *streamResumeTracker) canResume() bool {
	return !t.finished && !t.toolSeen && !t.partialTooLarge && (t.text.Len() > 0 || t.reasoning.Len() > 0)
}

func resumeTextTail(text string) string {
	start := len(text)
	for count := 0; start > 0 && count < maxResumeOverlapRunes; count++ {
		_, width := utf8.DecodeLastRuneInString(text[:start])
		start -= width
	}
	return text[start:]
}

func resumeOverlap(text, tail string) int {
	prefix, suffix := []rune(text), []rune(tail)
	for length := min(len(prefix), len(suffix), maxResumeOverlapRunes); length >= 4; length-- {
		if string(prefix[:length]) == string(suffix[len(suffix)-length:]) {
			return length
		}
	}
	return 0
}

func buildResumeHostRequest(baseReq hostRequest, bodySnapshot map[string]json.RawMessage, partial, reasoning string) (hostRequest, bool) {
	if len(bodySnapshot) == 0 || (partial == "" && reasoning == "") {
		return hostRequest{}, false
	}
	if rawN := bytes.TrimSpace(bodySnapshot["n"]); len(rawN) > 0 && !bytes.Equal(rawN, []byte("1")) && !bytes.Equal(rawN, []byte("null")) {
		return hostRequest{}, false
	}
	messages, err := compatibilityMessages(bodySnapshot)
	if err != nil || len(messages) == 0 {
		return hostRequest{}, false
	}
	nextBody := make(map[string]json.RawMessage, len(bodySnapshot))
	maps.Copy(nextBody, bodySnapshot)
	nextMsgs := make([]map[string]json.RawMessage, len(messages), len(messages)+2)
	copy(nextMsgs, messages)
	if partial != "" {
		aMsg, _ := json.Marshal(map[string]string{"role": "assistant", "content": partial})
		uMsg, _ := json.Marshal(map[string]string{"role": "user", "content": resumeInstruction})
		var am, um map[string]json.RawMessage
		_ = json.Unmarshal(aMsg, &am)
		_ = json.Unmarshal(uMsg, &um)
		nextMsgs = append(nextMsgs, am, um)
	} else {
		uMsg, _ := json.Marshal(map[string]string{"role": "user", "content": reasoningResumePrefix + reasoning})
		var um map[string]json.RawMessage
		_ = json.Unmarshal(uMsg, &um)
		nextMsgs = append(nextMsgs, um)
	}
	if err := compatibilitySet(nextBody, "messages", nextMsgs); err != nil {
		return hostRequest{}, false
	}
	nextBody["stream"] = json.RawMessage("true")
	plain, err := marshalOrderedChatBody(nextBody)
	if err != nil || len(plain) > maxChatPayload {
		return hostRequest{}, false
	}
	var compressed bytes.Buffer
	gz := gzip.NewWriter(&compressed)
	if _, err := gz.Write(plain); err != nil {
		return hostRequest{}, false
	}
	if err := gz.Close(); err != nil {
		return hostRequest{}, false
	}
	headers := make(map[string][]string, len(baseReq.Headers))
	for k, v := range baseReq.Headers {
		headers[k] = append([]string(nil), v...)
	}
	var fresh [16]byte
	_, _ = rand.Read(fresh[:])
	msgID := hex.EncodeToString(fresh[:])
	headers["X-Conversation-Message-ID"] = []string{msgID}
	headers["X-Request-ID"] = []string{msgID}
	return hostRequest{
		Method:         baseReq.Method,
		URL:            baseReq.URL,
		Headers:        headers,
		Body:           compressed.Bytes(),
		HostCallbackID: baseReq.HostCallbackID,
	}, true
}

func attemptChatStreamResume(
	ctx context.Context,
	call func(string, []byte) ([]byte, error),
	baseReq hostRequest,
	bodySnapshot map[string]json.RawMessage,
	model string,
	toolNames map[string]string,
	tracker *streamResumeTracker,
	emit func([]byte) error,
) error {
	resumeReq, ok := buildResumeHostRequest(baseReq, bodySnapshot, tracker.text.String(), tracker.reasoning.String())
	if !ok {
		return failure("upstream_stream_incomplete", "WorkBuddy chat stream ended before completion", http.StatusBadGateway)
	}
	var opened struct {
		StatusCode int                 `json:"status_code"`
		Headers    map[string][]string `json:"headers"`
		StreamID   string              `json:"stream_id"`
	}
	if err := hostRPC(call, "host.http.do_stream", resumeReq, &opened); err != nil {
		return err
	}
	if opened.StreamID == "" {
		return failure("host_callback_failed", "host returned no upstream stream ID", http.StatusBadGateway)
	}
	lease := &chatLease{call: call, upstream: opened.StreamID, callbackID: baseReq.HostCallbackID}
	stopCancel := context.AfterFunc(ctx, func() {
		_ = lease.closeUpstream()
	})
	defer func() {
		_ = lease.closeUpstream()
		stopCancel()
	}()
	if opened.StatusCode < 200 || opened.StatusCode >= 300 {
		return failure("upstream_stream_incomplete", "WorkBuddy chat stream continuation failed", http.StatusBadGateway)
	}

	tail := resumeTextTail(tracker.text.String())
	trimming := tail != ""
	var pending []map[string]json.RawMessage
	var pendingText []rune

	emitChunk := func(chunk map[string]json.RawMessage) error {
		encoded, err := json.Marshal(chunk)
		if err != nil {
			return err
		}
		frame := make([]byte, 0, len(encoded)+8)
		frame = append(frame, "data: "...)
		frame = append(frame, encoded...)
		frame = append(frame, '\n', '\n')
		return emit(frame)
	}
	flushPending := func() error {
		trimming = false
		overlap := resumeOverlap(string(pendingText), tail)
		for _, chunk := range pending {
			var choices []map[string]json.RawMessage
			if json.Unmarshal(chunk["choices"], &choices) == nil && len(choices) == 1 && overlap > 0 {
				var delta map[string]json.RawMessage
				if json.Unmarshal(choices[0]["delta"], &delta) == nil && delta != nil {
					if rawContent, ok := delta["content"]; ok {
						text := compatibilityString(rawContent)
						for overlap > 0 && text != "" {
							_, w := utf8.DecodeRuneInString(text)
							text = text[w:]
							overlap--
						}
						if encoded, err := json.Marshal(text); err == nil {
							delta["content"] = encoded
						}
						if encodedDelta, err := json.Marshal(delta); err == nil {
							choices[0]["delta"] = encodedDelta
						}
						if encodedChoices, err := json.Marshal(choices); err == nil {
							chunk["choices"] = encodedChoices
						}
					}
				}
			}
			if err := emitChunk(chunk); err != nil {
				return err
			}
		}
		pending = nil
		pendingText = nil
		return nil
	}

	read := func() ([]byte, bool, error) { return lease.read(ctx) }
	_, err := consumeChatStream(read, model, toolNames, func(frame []byte) error {
		var dec eventStreamDecoder
		var emitErr error
		_, _ = dec.feed(frame, func(event streamEvent) (bool, error) {
			if !event.hasData {
				return false, nil
			}
			data := bytes.TrimSpace(event.data)
			if bytes.Equal(data, []byte("[DONE]")) {
				if trimming {
					if err := flushPending(); err != nil {
						emitErr = err
						return true, err
					}
				}
				if err := emit([]byte("data: [DONE]\n\n")); err != nil {
					emitErr = err
					return true, err
				}
				return false, nil
			}
			var chunk map[string]json.RawMessage
			if json.Unmarshal(data, &chunk) != nil || chunk == nil {
				return false, nil
			}
			if tracker.responseID != "" {
				if encoded, err := json.Marshal(tracker.responseID); err == nil {
					chunk["id"] = encoded
				}
			}
			if len(tracker.created) > 0 {
				chunk["created"] = tracker.created
			}
			var choices []map[string]json.RawMessage
			finished := false
			if json.Unmarshal(chunk["choices"], &choices) == nil && len(choices) == 1 {
				finished = chatHasFinishReason(choices[0]["finish_reason"])
				var delta map[string]json.RawMessage
				if json.Unmarshal(choices[0]["delta"], &delta) == nil && delta != nil {
					delete(delta, "role")
					delete(delta, "reasoning")
					delete(delta, "reasoning_content")
					delete(delta, "reasoning_details")
					if len(delta) == 0 && !finished && !chatHasJSONValue(chunk["usage"]) {
						return false, nil
					}
					if encodedDelta, err := json.Marshal(delta); err == nil {
						choices[0]["delta"] = encodedDelta
					}
					if encodedChoices, err := json.Marshal(choices); err == nil {
						chunk["choices"] = encodedChoices
					}
					if trimming {
						for _, r := range compatibilityString(delta["content"]) {
							if len(pendingText) >= maxResumeOverlapRunes {
								break
							}
							pendingText = append(pendingText, r)
						}
					}
				}
			}
			if !trimming {
				if err := emitChunk(chunk); err != nil {
					emitErr = err
					return true, err
				}
				return false, nil
			}
			pending = append(pending, chunk)
			if len(pendingText) >= maxResumeOverlapRunes || len(pendingText) >= utf8.RuneCountInString(tail) || len(pending) >= 64 || finished {
				if err := flushPending(); err != nil {
					emitErr = err
					return true, err
				}
			}
			return false, nil
		}, func() error { return nil })
		return emitErr
	})
	if err == nil && trimming {
		err = flushPending()
	}
	return err
}
