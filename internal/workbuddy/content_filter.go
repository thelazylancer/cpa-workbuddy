package workbuddy

import (
	"encoding/json"
	"strings"
)

const (
	contentFilterTextLimit = 1024
	contentFilterReplyText = "抱歉，系统检测到您当前输入的信息存在敏感内容，我无法响应您的请求，请检查后重新输入"
)

func compactFilterText(text string) string {
	var b strings.Builder
	b.Grow(len(text))
	for _, r := range text {
		switch r {
		case ' ', '\t', '\r', '\n':
			continue
		case ',':
			b.WriteRune('，')
		default:
			b.WriteRune(r)
		}
	}
	return strings.TrimRight(b.String(), "。.!！")
}

func isFilterReplyExact(text string) bool {
	return compactFilterText(text) == contentFilterReplyText
}

func isFilterReplyPrefix(text string) bool {
	c := compactFilterText(text)
	if c == "" {
		return true
	}
	return strings.HasPrefix(contentFilterReplyText, c)
}

type contentFilterDetector struct {
	content      strings.Builder
	refusal      strings.Builder
	overflow     bool
	hasTools     bool
	hasReasoning bool
	explicit     bool
}

func (d *contentFilterDetector) feedChunk(chunk map[string]json.RawMessage) {
	var rawChoices []json.RawMessage
	if raw, ok := chunk["choices"]; !ok || json.Unmarshal(raw, &rawChoices) != nil {
		return
	}
	for _, rawChoice := range rawChoices {
		var choice map[string]json.RawMessage
		if json.Unmarshal(rawChoice, &choice) != nil || choice == nil {
			continue
		}
		var reason string
		if raw := choice["finish_reason"]; chatHasFinishReason(raw) && json.Unmarshal(raw, &reason) == nil {
			if reason == "content_filter" || reason == "content-filter" {
				d.explicit = true
			}
		}
		var delta map[string]json.RawMessage
		if raw := choice["delta"]; !chatHasJSONValue(raw) || json.Unmarshal(raw, &delta) != nil || delta == nil {
			continue
		}
		if raw := delta["tool_calls"]; chatHasJSONValue(raw) && strings.TrimSpace(string(raw)) != "[]" {
			d.hasTools = true
		}
		for _, rk := range []string{"reasoning", "reasoning_content"} {
			var rText string
			if raw := delta[rk]; chatHasJSONValue(raw) && json.Unmarshal(raw, &rText) == nil && rText != "" {
				d.hasReasoning = true
			}
		}
		for _, pair := range []struct {
			key string
			dst *strings.Builder
		}{{"content", &d.content}, {"refusal", &d.refusal}} {
			var text string
			if raw := delta[pair.key]; chatHasJSONValue(raw) && json.Unmarshal(raw, &text) == nil && text != "" {
				rem := contentFilterTextLimit - pair.dst.Len()
				if len(text) > rem {
					d.overflow = true
					if rem > 0 {
						pair.dst.WriteString(text[:rem])
					}
				} else {
					pair.dst.WriteString(text)
				}
			}
		}
	}
}

func (d *contentFilterDetector) detected() bool {
	if d.explicit {
		return true
	}
	if d.overflow {
		return false
	}
	return isFilterReplyExact(d.content.String()) || isFilterReplyExact(d.refusal.String())
}

func (d *contentFilterDetector) retrySafe() bool {
	if !d.detected() || d.overflow || d.hasTools || d.hasReasoning {
		return false
	}
	c := d.content.String()
	r := d.refusal.String()
	cOK := strings.TrimSpace(c) == "" || isFilterReplyExact(c)
	rOK := strings.TrimSpace(r) == "" || isFilterReplyExact(r)
	return cOK && rOK
}

// shouldHoldPrefix returns true while accumulated text is still a plausible
// prefix of the pure refusal message (no tools, no reasoning, no overflow).
func (d *contentFilterDetector) shouldHoldPrefix() bool {
	if d.overflow || d.hasTools || d.hasReasoning {
		return false
	}
	c := d.content.String()
	r := d.refusal.String()
	if c == "" && r == "" {
		return false
	}
	return (c == "" || isFilterReplyPrefix(c)) && (r == "" || isFilterReplyPrefix(r))
}
