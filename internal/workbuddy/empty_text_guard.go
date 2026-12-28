package workbuddy

import (
	"bytes"
	"encoding/json"
	"strings"
)

const emptyTextPartFill = " "

// guardEmptyTextParts prevents upstream 400/11151 ("a message has empty content")
// without removing content parts or rewriting unrelated tool-result JSON bytes.
//
// Two shapes trigger 11151 upstream:
//  1. Array content containing {"type":"text","text":""} (or missing text).
//  2. String content whose trimmed text starts with '[' and parses as a JSON
//     array of objects containing an empty text part (upstream sniffs it).
func guardEmptyTextParts(messages []chatMessage) error {
	for i := range messages {
		raw := bytes.TrimSpace(messages[i].fields["content"])
		if len(raw) == 0 {
			continue
		}
		switch raw[0] {
		case '[':
			var parts []map[string]json.RawMessage
			if json.Unmarshal(raw, &parts) != nil {
				continue
			}
			changed := false
			for _, part := range parts {
				if part == nil {
					continue
				}
				kind := compatibilityString(part["type"])
				if kind != "text" && !(kind == "" && part["text"] != nil) {
					continue
				}
				if isEmptyTextField(part["text"]) {
					part["text"] = json.RawMessage(`"` + emptyTextPartFill + `"`)
					changed = true
				}
			}
			if changed {
				encoded, err := json.Marshal(parts)
				if err != nil {
					return failure("invalid_request", "cannot encode repaired message content", 400)
				}
				messages[i].fields["content"] = encoded
			}
		case '"':
			var text string
			if json.Unmarshal(raw, &text) != nil {
				continue
			}
			if repaired, ok := fillSniffedEmptyTextString(text); ok {
				encoded, err := json.Marshal(repaired)
				if err != nil {
					return failure("invalid_request", "cannot encode repaired text content", 400)
				}
				messages[i].fields["content"] = encoded
			}
		}
	}
	return nil
}

func isEmptyTextField(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) || bytes.Equal(trimmed, []byte(`""`)) {
		return true
	}
	return false
}

// cleanEmptyChatTurns drops empty system turns and empty assistant turns that
// have neither tool_calls nor non-empty reasoning strings (preventing 400/11151
// on strict models such as kimi-k3.2-flash). Pure-thinking assistant turns are
// preserved with content normalized to null when content was [].
func cleanEmptyChatTurns(messages []chatMessage) []chatMessage {
	if len(messages) == 0 {
		return messages
	}
	out := make([]chatMessage, 0, len(messages))
	for _, msg := range messages {
		if msg.role == "system" && isChatContentVisiblyEmpty(msg.fields["content"]) {
			continue
		}
		if msg.role == "assistant" {
			hasTools := hasChatToolCalls(msg.fields) || nonemptyChatValue(msg.fields["function_call"])
			hasReason := hasNonEmptyReasoningString(msg.fields)
			if isChatContentVisiblyEmpty(msg.fields["content"]) {
				if !hasTools && !hasReason {
					continue
				}
				trimmed := bytes.TrimSpace(msg.fields["content"])
				if len(trimmed) >= 2 && trimmed[0] == '[' && trimmed[len(trimmed)-1] == ']' {
					msg.fields["content"] = json.RawMessage("null")
				}
			}
		}
		out = append(out, msg)
	}
	return out
}

func isChatContentVisiblyEmpty(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) || bytes.Equal(trimmed, []byte(`""`)) {
		return true
	}
	if len(trimmed) >= 2 && trimmed[0] == '[' && trimmed[len(trimmed)-1] == ']' {
		return len(bytes.TrimSpace(trimmed[1:len(trimmed)-1])) == 0
	}
	return false
}

// fillSniffedEmptyTextString performs byte-exact span replacement inside a
// JSON array string so large integers, Unicode escapes, and key order survive.
func fillSniffedEmptyTextString(content string) (string, bool) {
	stripped := strings.TrimLeft(content, " \t\r\n")
	lead := len(content) - len(stripped)
	if !strings.HasPrefix(stripped, "[") || !json.Valid([]byte(stripped)) {
		return content, false
	}
	elems, ok := scanJSONContainerValues(stripped, '[')
	if !ok || len(elems) == 0 {
		return content, false
	}
	type textSpan struct {
		start, end int
		repl       string
	}
	var spans []textSpan
	for _, e := range elems {
		elem := stripped[e.start:e.end]
		if len(elem) == 0 || elem[0] != '{' {
			return content, false
		}
		fields, ok := scanJSONContainerValues(elem, '{')
		if !ok {
			return content, false
		}
		isText := false
		hasText := false
		var textElem jsonRawSpan
		for _, f := range fields {
			val := elem[f.start:f.end]
			if f.key == "type" && val == `"text"` {
				isText = true
			} else if f.key == "text" {
				hasText = true
				textElem = f
			}
		}
		if !isText {
			continue
		}
		if hasText {
			val := strings.TrimSpace(elem[textElem.start:textElem.end])
			if val == `""` || val == "null" {
				spans = append(spans, textSpan{
					start: e.start + textElem.start,
					end:   e.start + textElem.end,
					repl:  `"` + emptyTextPartFill + `"`,
				})
			}
			continue
		}
		// Insert "text":" " immediately before the closing brace.
		closePos := strings.LastIndexByte(elem, '}')
		if closePos <= 0 {
			continue
		}
		prefix := `,"text":"` + emptyTextPartFill + `"`
		if strings.TrimSpace(elem[1:closePos]) == "" {
			prefix = `"text":"` + emptyTextPartFill + `"`
		}
		spans = append(spans, textSpan{
			start: e.start + closePos,
			end:   e.start + closePos,
			repl:  prefix,
		})
	}
	if len(spans) == 0 {
		return content, false
	}
	var b strings.Builder
	b.Grow(len(content) + 16*len(spans))
	b.WriteString(content[:lead])
	prev := 0
	for _, sp := range spans {
		b.WriteString(stripped[prev:sp.start])
		b.WriteString(sp.repl)
		prev = sp.end
	}
	b.WriteString(stripped[prev:])
	return b.String(), true
}

type jsonRawSpan struct {
	key        string
	start, end int
}

// scanJSONContainerValues locates each element (for '[') or key-value (for '{')
// byte range inside valid JSON without decoding numeric values.
func scanJSONContainerValues(src string, open byte) ([]jsonRawSpan, bool) {
	pos := 0
	skipWS := func() {
		for pos < len(src) && (src[pos] == ' ' || src[pos] == '\t' || src[pos] == '\r' || src[pos] == '\n') {
			pos++
		}
	}
	scanString := func() (int, int, bool) {
		if pos >= len(src) || src[pos] != '"' {
			return 0, 0, false
		}
		start := pos
		pos++
		for pos < len(src) {
			c := src[pos]
			if c == '\\' {
				pos += 2
				continue
			}
			if c == '"' {
				pos++
				return start, pos, true
			}
			pos++
		}
		return 0, 0, false
	}
	var scanValue func() (int, int, bool)
	scanValue = func() (int, int, bool) {
		skipWS()
		if pos >= len(src) {
			return 0, 0, false
		}
		start := pos
		switch src[pos] {
		case '"':
			return scanString()
		case '{', '[':
			depth := 0
			inStr := false
			for pos < len(src) {
				c := src[pos]
				if inStr {
					if c == '\\' {
						pos += 2
						continue
					}
					if c == '"' {
						inStr = false
					}
				} else {
					switch c {
					case '"':
						inStr = true
					case '{', '[':
						depth++
					case '}', ']':
						depth--
						if depth == 0 {
							pos++
							return start, pos, true
						}
					}
				}
				pos++
			}
			return 0, 0, false
		default:
			for pos < len(src) && !strings.ContainsRune(",}] \t\r\n", rune(src[pos])) {
				pos++
			}
			if pos == start {
				return 0, 0, false
			}
			return start, pos, true
		}
	}

	skipWS()
	if pos >= len(src) || src[pos] != open {
		return nil, false
	}
	closeByte := byte(']')
	if open == '{' {
		closeByte = '}'
	}
	pos++
	var out []jsonRawSpan
	for {
		skipWS()
		if pos >= len(src) {
			return nil, false
		}
		if src[pos] == closeByte {
			return out, true
		}
		var key string
		if open == '{' {
			ks, ke, ok := scanString()
			if !ok {
				return nil, false
			}
			if json.Unmarshal([]byte(src[ks:ke]), &key) != nil {
				return nil, false
			}
			skipWS()
			if pos >= len(src) || src[pos] != ':' {
				return nil, false
			}
			pos++
		}
		vs, ve, ok := scanValue()
		if !ok {
			return nil, false
		}
		out = append(out, jsonRawSpan{key: key, start: vs, end: ve})
		skipWS()
		if pos >= len(src) {
			return nil, false
		}
		if src[pos] == ',' {
			pos++
			continue
		}
		if src[pos] == closeByte {
			return out, true
		}
		return nil, false
	}
}
