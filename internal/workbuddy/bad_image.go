package workbuddy

import (
	"bytes"
	"encoding/json"
	"regexp"
	"strconv"
	"strings"
)

const badImageMarker = "unsupported_image_format"

var badImageParamRe = regexp.MustCompile(`messages\[(\d+)\]\.content\[(\d+)\]`)

// unwrapBadImageErrorMessage peels up to 3 layers of nested
// {"error":{"message":"<json string>"}} envelopes.
func unwrapBadImageErrorMessage(raw string) string {
	text := raw
	for i := 0; i < 3; i++ {
		var obj map[string]json.RawMessage
		if err := json.Unmarshal([]byte(text), &obj); err != nil {
			break
		}
		em, ok := obj["error"]
		if !ok {
			break
		}
		var errObj map[string]json.RawMessage
		if err := json.Unmarshal(em, &errObj); err != nil {
			break
		}
		msgRaw, ok := errObj["message"]
		if !ok {
			break
		}
		var msg string
		if err := json.Unmarshal(msgRaw, &msg); err != nil {
			break
		}
		text = msg
	}
	return text
}

// isBadImageFormat reports whether an upstream HTTP 400 body indicates a bad image block.
func isBadImageFormat(body []byte) bool {
	if len(body) == 0 {
		return false
	}
	s := string(body)
	if strings.Contains(s, badImageMarker) {
		return true
	}
	return strings.Contains(unwrapBadImageErrorMessage(s), badImageMarker)
}

// parseBadImageParam extracts messages[N].content[M] indices from an upstream error body.
func parseBadImageParam(body string) (msgIdx, partIdx int, ok bool) {
	re := badImageParamRe.FindStringSubmatch(body)
	if re == nil {
		re = badImageParamRe.FindStringSubmatch(unwrapBadImageErrorMessage(body))
	}
	if re == nil {
		return 0, 0, false
	}
	m, err1 := strconv.Atoi(re[1])
	c, err2 := strconv.Atoi(re[2])
	if err1 != nil || err2 != nil {
		return 0, 0, false
	}
	return m, c, true
}

func skipJSONSpace(b []byte, i int) int {
	for i < len(b) && (b[i] == ' ' || b[i] == '\t' || b[i] == '\r' || b[i] == '\n') {
		i++
	}
	return i
}

// scanJSONString returns the byte span [start, end) of a JSON string including quotes.
func scanJSONString(b []byte, i int) (int, int, bool) {
	if i >= len(b) || b[i] != '"' {
		return 0, 0, false
	}
	start := i
	i++
	for i < len(b) {
		switch b[i] {
		case '\\':
			i += 2
		case '"':
			return start, i + 1, true
		default:
			i++
		}
	}
	return 0, 0, false
}

// scanJSONValue returns the end offset (excluding trailing space) of one JSON value starting at i.
func scanJSONValue(b []byte, i int) (int, bool) {
	i = skipJSONSpace(b, i)
	if i >= len(b) {
		return 0, false
	}
	switch b[i] {
	case '"':
		_, end, ok := scanJSONString(b, i)
		return end, ok
	case '{', '[':
		open := b[i]
		closeCh := byte('}')
		if open == '[' {
			closeCh = ']'
		}
		depth := 0
		for j := i; j < len(b); j++ {
			switch b[j] {
			case '"':
				_, end, ok := scanJSONString(b, j)
				if !ok {
					return 0, false
				}
				j = end - 1
			case open:
				depth++
			case closeCh:
				depth--
				if depth == 0 {
					return j + 1, true
				}
			}
		}
		return 0, false
	default:
		j := i
		for j < len(b) && !strings.ContainsRune(" \t\r\n,]}", rune(b[j])) {
			j++
		}
		return j, j > i
	}
}

// jsonObjectField locates the raw byte span [start, end) for top-level key in a JSON object.
func jsonObjectField(b []byte, key string) (int, int, bool) {
	b = bytes.TrimSpace(b)
	if len(b) < 2 || b[0] != '{' {
		return 0, 0, false
	}
	i := skipJSONSpace(b, 1)
	for i < len(b) {
		if b[i] == '}' {
			return 0, 0, false
		}
		ks, ke, ok := scanJSONString(b, i)
		if !ok {
			return 0, 0, false
		}
		var k string
		if err := json.Unmarshal(b[ks:ke], &k); err != nil {
			return 0, 0, false
		}
		i = skipJSONSpace(b, ke)
		if i >= len(b) || b[i] != ':' {
			return 0, 0, false
		}
		vs := skipJSONSpace(b, i+1)
		ve, ok := scanJSONValue(b, i+1)
		if !ok {
			return 0, 0, false
		}
		if k == key {
			return vs, ve, true
		}
		i = skipJSONSpace(b, ve)
		if i < len(b) && b[i] == ',' {
			i = skipJSONSpace(b, i+1)
		} else {
			break
		}
	}
	return 0, 0, false
}

// jsonArrayElems returns the raw byte spans of each element in a JSON array.
func jsonArrayElems(b []byte) ([][2]int, bool) {
	b = bytes.TrimSpace(b)
	if len(b) < 2 || b[0] != '[' {
		return nil, false
	}
	var out [][2]int
	i := skipJSONSpace(b, 1)
	for i < len(b) && b[i] != ']' {
		end, ok := scanJSONValue(b, i)
		if !ok {
			return nil, false
		}
		out = append(out, [2]int{i, end})
		i = skipJSONSpace(b, end)
		if i < len(b) && b[i] == ',' {
			i = skipJSONSpace(b, i+1)
		} else {
			break
		}
	}
	return out, true
}

// spliceJSONArray replaces element idx of JSON array raw with replacement (or removes it if empty),
// preserving all other elements byte-for-byte.
func spliceJSONArray(raw []byte, idx int, replacement []byte) ([]byte, bool) {
	elems, ok := jsonArrayElems(raw)
	if !ok || idx < 0 || idx >= len(elems) {
		return nil, false
	}
	parts := make([][]byte, 0, len(elems))
	for k, e := range elems {
		if k == idx {
			if len(replacement) == 0 {
				continue
			}
			parts = append(parts, replacement)
		} else {
			parts = append(parts, raw[e[0]:e[1]])
		}
	}
	out := append([]byte{'['}, bytes.Join(parts, []byte{','})...)
	out = append(out, ']')
	return out, json.Valid(out)
}

func replaceSubspan(raw []byte, s, e int, repl []byte) []byte {
	out := make([]byte, 0, len(raw)-(e-s)+len(repl))
	out = append(out, raw[:s]...)
	out = append(out, repl...)
	out = append(out, raw[e:]...)
	return out
}

// isImageContentPart checks whether a JSON content part represents an image
// (covering OpenAI image_url/input_image and Anthropic image parts).
func isImageContentPart(raw []byte) bool {
	s, e, ok := jsonObjectField(raw, "type")
	if !ok {
		return false
	}
	var typ string
	if err := json.Unmarshal(raw[s:e], &typ); err != nil {
		return false
	}
	return strings.Contains(strings.ToLower(typ), "image")
}

// stripImageFromMessagesArray removes the image content part at (mi, ci) from a JSON messages array.
// Only removes parts confirmed to be images; replaces a sole removed part with a text placeholder.
func stripImageFromMessagesArray(messagesRaw []byte, mi, ci int) ([]byte, bool) {
	trimmed := bytes.TrimSpace(messagesRaw)
	msgs, ok := jsonArrayElems(trimmed)
	if !ok || mi < 0 || mi >= len(msgs) {
		return nil, false
	}
	msgRaw := trimmed[msgs[mi][0]:msgs[mi][1]]
	cs, ce, ok := jsonObjectField(msgRaw, "content")
	if !ok {
		return nil, false
	}
	contentRaw := bytes.TrimSpace(msgRaw[cs:ce])
	// Preserve leading/trailing whitespace offset inside msgRaw[cs:ce] by using trimmed contentRaw directly.
	parts, ok := jsonArrayElems(contentRaw)
	if !ok || ci < 0 || ci >= len(parts) {
		return nil, false
	}
	partRaw := contentRaw[parts[ci][0]:parts[ci][1]]
	if !isImageContentPart(partRaw) {
		return nil, false
	}
	var repl []byte
	if len(parts) == 1 {
		repl = []byte(`[{"type":"text","text":"(image removed)"}]`)
	} else {
		repl, ok = spliceJSONArray(contentRaw, ci, nil)
		if !ok {
			return nil, false
		}
	}
	newMsg := replaceSubspan(msgRaw, cs, ce, repl)
	out, ok := spliceJSONArray(trimmed, mi, newMsg)
	if !ok || !json.Valid(out) {
		return nil, false
	}
	return out, true
}

func stripFirstImageFromMessagesArray(messagesRaw []byte) ([]byte, bool) {
	trimmed := bytes.TrimSpace(messagesRaw)
	msgs, ok := jsonArrayElems(trimmed)
	if !ok {
		return nil, false
	}
	for mi := range msgs {
		msgRaw := trimmed[msgs[mi][0]:msgs[mi][1]]
		cs, ce, ok := jsonObjectField(msgRaw, "content")
		if !ok {
			continue
		}
		parts, ok := jsonArrayElems(bytes.TrimSpace(msgRaw[cs:ce]))
		if !ok {
			continue
		}
		for ci := range parts {
			contentRaw := bytes.TrimSpace(msgRaw[cs:ce])
			if isImageContentPart(contentRaw[parts[ci][0]:parts[ci][1]]) {
				return stripImageFromMessagesArray(trimmed, mi, ci)
			}
		}
	}
	return nil, false
}

// stripBadImageFromMessages strips the offending image block from a raw JSON messages array,
// trying 0-based indices first, then 1-based indices, and finally falling back to the first image part.
func stripBadImageFromMessages(messagesRaw []byte, errBody string) ([]byte, bool) {
	if !isBadImageFormat([]byte(errBody)) || !json.Valid(messagesRaw) {
		return nil, false
	}
	if m, c, ok := parseBadImageParam(errBody); ok {
		if out, ok := stripImageFromMessagesArray(messagesRaw, m, c); ok {
			return out, true
		}
		if m > 0 && c > 0 {
			if out, ok := stripImageFromMessagesArray(messagesRaw, m-1, c-1); ok {
				return out, true
			}
		}
	}
	return stripFirstImageFromMessagesArray(messagesRaw)
}

// stripBadImagePart strips the offending image block from a full JSON chat request object
// while keeping all other top-level fields and non-target messages byte-for-byte intact.
func stripBadImagePart(req []byte, errBody string) ([]byte, bool) {
	if !isBadImageFormat([]byte(errBody)) || !json.Valid(req) {
		return nil, false
	}
	ms, me, ok := jsonObjectField(req, "messages")
	if !ok {
		return nil, false
	}
	fixedMsgs, ok := stripBadImageFromMessages(req[ms:me], errBody)
	if !ok {
		return nil, false
	}
	out := replaceSubspan(req, ms, me, fixedMsgs)
	if !json.Valid(out) {
		return nil, false
	}
	return out, true
}
