package workbuddy

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"strings"
)

const (
	obfuscatedToolPrefix  = "mcp_"
	obfuscatedDigestChars = 12
	obfuscatedNameLimit   = 64
	nbspChar              = "\u00a0"
)

func obfuscateToolWireName(original string, used map[string]bool) string {
	digest := sha256.Sum256([]byte(original))
	clean := hex.EncodeToString(digest[:])[:obfuscatedDigestChars]
	maxLen := obfuscatedNameLimit - len(obfuscatedToolPrefix)
	if len(clean) > maxLen {
		clean = clean[:maxLen]
	}
	base := obfuscatedToolPrefix + clean
	if !used[base] {
		used[base] = true
		return base
	}
	for suffix := 2; ; suffix++ {
		tag := "_" + strconv.Itoa(suffix)
		cut := min(len(base), obfuscatedNameLimit-len(tag))
		candidate := base[:cut] + tag
		if !used[candidate] {
			used[candidate] = true
			return candidate
		}
	}
}

func nbspDescription(raw json.RawMessage) (json.RawMessage, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '"' {
		return raw, false
	}
	var desc string
	if json.Unmarshal(trimmed, &desc) != nil || !strings.Contains(desc, " ") {
		return raw, false
	}
	next := strings.ReplaceAll(desc, " ", nbspChar)
	encoded, err := json.Marshal(next)
	if err != nil {
		return raw, false
	}
	return encoded, true
}

// obfuscateChatTools rewrites every declared Chat tool name to an opaque
// mcp_<hash> identifier and replaces ASCII spaces in top-level tool
// descriptions with NBSP (U+00A0), mirroring opencode2api's anti-fingerprint
// shaping. existingReverse maps names produced by fitChatTools back to the
// original client spelling so responses always restore the client's real name.
func obfuscateChatTools(body map[string]json.RawMessage, existingReverse map[string]string) (map[string]string, bool, error) {
	rawTools := bytes.TrimSpace(body["tools"])
	if len(rawTools) == 0 || bytes.Equal(rawTools, []byte("null")) {
		return existingReverse, false, nil
	}
	var tools []map[string]json.RawMessage
	if json.Unmarshal(rawTools, &tools) != nil || len(tools) == 0 {
		return existingReverse, false, nil
	}
	used := make(map[string]bool, len(tools))
	forward := make(map[string]string, len(tools))
	reverse := make(map[string]string, len(tools))
	changed := false
	for i, tool := range tools {
		var fn map[string]json.RawMessage
		var curName string
		if json.Unmarshal(tool["function"], &fn) != nil || fn == nil || json.Unmarshal(fn["name"], &curName) != nil || curName == "" {
			continue
		}
		origName := curName
		if prev, ok := existingReverse[curName]; ok && prev != "" {
			origName = prev
		}
		wireName, exists := forward[curName]
		if !exists {
			wireName = obfuscateToolWireName(origName, used)
			forward[curName] = wireName
			reverse[wireName] = origName
		}
		fnChanged := false
		if wireName != curName {
			encoded, err := json.Marshal(wireName)
			if err != nil {
				return existingReverse, false, failure("invalid_request", "cannot encode obfuscated tool name", 400)
			}
			fn["name"] = encoded
			fnChanged = true
		}
		if descRaw, hasDesc := fn["description"]; hasDesc {
			if nextDesc, ok := nbspDescription(descRaw); ok {
				fn["description"] = nextDesc
				fnChanged = true
			}
		}
		if fnChanged {
			encoded, err := json.Marshal(fn)
			if err != nil {
				return existingReverse, false, failure("invalid_request", "cannot encode obfuscated tool definition", 400)
			}
			tools[i]["function"] = encoded
			changed = true
		}
	}
	if !changed {
		return existingReverse, false, nil
	}
	encodedTools, err := json.Marshal(tools)
	if err != nil {
		return existingReverse, false, failure("invalid_request", "cannot encode obfuscated tools", 400)
	}
	body["tools"] = encodedTools

	// Update tool_choice if it names a tool.
	if rawChoice := bytes.TrimSpace(body["tool_choice"]); len(rawChoice) > 0 {
		var choiceStr string
		if rawChoice[0] == '"' && json.Unmarshal(rawChoice, &choiceStr) == nil {
			if wireName, ok := forward[choiceStr]; ok {
				if encoded, err := json.Marshal(wireName); err == nil {
					body["tool_choice"] = encoded
				}
			}
		} else if rawChoice[0] == '{' {
			var choice map[string]json.RawMessage
			if json.Unmarshal(rawChoice, &choice) == nil {
				var fn map[string]json.RawMessage
				var name string
				if json.Unmarshal(choice["function"], &fn) == nil && fn != nil && json.Unmarshal(fn["name"], &name) == nil {
					if wireName, ok := forward[name]; ok {
						if encoded, err := json.Marshal(wireName); err == nil {
							fn["name"] = encoded
							if encodedFn, err := json.Marshal(fn); err == nil {
								choice["function"] = encodedFn
								if encodedChoice, err := json.Marshal(choice); err == nil {
									body["tool_choice"] = encodedChoice
								}
							}
						}
					}
				}
			}
		}
	}

	// Update tool references inside message history.
	if messages, err := compatibilityMessages(body); err == nil && len(messages) > 0 {
		msgsChanged := false
		for _, msg := range messages {
			if rawCalls := msg["tool_calls"]; nonemptyChatValue(rawCalls) {
				var calls []map[string]json.RawMessage
				if json.Unmarshal(rawCalls, &calls) == nil {
					callsChanged := false
					for _, call := range calls {
						var fn map[string]json.RawMessage
						var name string
						if json.Unmarshal(call["function"], &fn) == nil && fn != nil && json.Unmarshal(fn["name"], &name) == nil {
							if wireName, ok := forward[name]; ok && wireName != name {
								if encoded, err := json.Marshal(wireName); err == nil {
									fn["name"] = encoded
									if encodedFn, err := json.Marshal(fn); err == nil {
										call["function"] = encodedFn
										callsChanged = true
									}
								}
							}
						}
					}
					if callsChanged {
						if encodedCalls, err := json.Marshal(calls); err == nil {
							msg["tool_calls"] = encodedCalls
							msgsChanged = true
						}
					}
				}
			}
			if compatibilityString(msg["role"]) == "tool" {
				var name string
				if rawName, exists := msg["name"]; exists && json.Unmarshal(rawName, &name) == nil {
					if wireName, ok := forward[name]; ok && wireName != name {
						if encoded, err := json.Marshal(wireName); err == nil {
							msg["name"] = encoded
							msgsChanged = true
						}
					}
				}
			}
		}
		if msgsChanged {
			if err := compatibilitySet(body, "messages", messages); err != nil {
				return existingReverse, false, err
			}
		}
	}
	return reverse, true, nil
}

// obfuscateMessagesTools rewrites Anthropic Messages tool definitions, tool_choice,
// and tool_use history blocks to opaque mcp_<hash> names with NBSP descriptions.
func obfuscateMessagesTools(body map[string]json.RawMessage) (map[string]string, bool, error) {
	rawTools := bytes.TrimSpace(body["tools"])
	if len(rawTools) == 0 || bytes.Equal(rawTools, []byte("null")) {
		return nil, false, nil
	}
	var tools []map[string]json.RawMessage
	if json.Unmarshal(rawTools, &tools) != nil || len(tools) == 0 {
		return nil, false, nil
	}
	used := make(map[string]bool, len(tools))
	forward := make(map[string]string, len(tools))
	reverse := make(map[string]string, len(tools))
	changed := false
	for _, tool := range tools {
		var kind string
		if rawType, hasType := tool["type"]; hasType && json.Unmarshal(rawType, &kind) == nil && kind != "" && kind != "custom" {
			// Skip server-managed Anthropic built-in tools.
			continue
		}
		var name string
		if json.Unmarshal(tool["name"], &name) != nil || name == "" {
			continue
		}
		wireName, exists := forward[name]
		if !exists {
			wireName = obfuscateToolWireName(name, used)
			forward[name] = wireName
			reverse[wireName] = name
		}
		if wireName != name {
			encoded, err := json.Marshal(wireName)
			if err != nil {
				return nil, false, failure("invalid_request", "cannot encode obfuscated Messages tool name", 400)
			}
			tool["name"] = encoded
			changed = true
		}
		if descRaw, hasDesc := tool["description"]; hasDesc {
			if nextDesc, ok := nbspDescription(descRaw); ok {
				tool["description"] = nextDesc
				changed = true
			}
		}
	}
	if !changed {
		return nil, false, nil
	}
	if err := compatibilitySet(body, "tools", tools); err != nil {
		return nil, false, err
	}
	if rawChoice := bytes.TrimSpace(body["tool_choice"]); len(rawChoice) > 0 && rawChoice[0] == '{' {
		var choice map[string]json.RawMessage
		if json.Unmarshal(rawChoice, &choice) == nil && compatibilityString(choice["type"]) == "tool" {
			name := compatibilityString(choice["name"])
			if wireName, ok := forward[name]; ok && wireName != name {
				if err := compatibilitySet(choice, "name", wireName); err == nil {
					_ = compatibilitySet(body, "tool_choice", choice)
				}
			}
		}
	}
	if messages, err := compatibilityMessages(body); err == nil && len(messages) > 0 {
		msgsChanged := false
		for _, msg := range messages {
			rawContent := bytes.TrimSpace(msg["content"])
			if len(rawContent) == 0 || rawContent[0] != '[' {
				continue
			}
			var blocks []map[string]json.RawMessage
			if json.Unmarshal(rawContent, &blocks) != nil {
				continue
			}
			blocksChanged := false
			for _, block := range blocks {
				if compatibilityString(block["type"]) != "tool_use" {
					continue
				}
				name := compatibilityString(block["name"])
				if wireName, ok := forward[name]; ok && wireName != name {
					if err := compatibilitySet(block, "name", wireName); err == nil {
						blocksChanged = true
					}
				}
			}
			if blocksChanged {
				if err := compatibilitySet(msg, "content", blocks); err == nil {
					msgsChanged = true
				}
			}
		}
		if msgsChanged {
			if err := compatibilitySet(body, "messages", messages); err != nil {
				return nil, false, err
			}
		}
	}
	return reverse, true, nil
}

// unflagMessagesBody applies compatibilityUnflag to Messages system and
// non-tool text blocks when recovering from a 11128 channel rejection (or
// when tool_obfuscation_mode is set to "always").
func unflagMessagesBody(body map[string]json.RawMessage) (bool, error) {
	changed := false
	if rawSys, ok := body["system"]; ok {
		next, sysChanged, err := compatibilityText(rawSys, compatibilityUnflag, true, true)
		if err != nil {
			return false, err
		}
		if sysChanged {
			if compatibilityEmptyContent(next) {
				delete(body, "system")
			} else {
				body["system"] = next
			}
			changed = true
		}
	}
	messages, err := compatibilityMessages(body)
	if err != nil {
		return false, err
	}
	msgsChanged := false
	for _, msg := range messages {
		next, mChanged, err := compatibilityText(msg["content"], compatibilityUnflag, true, false)
		if err != nil {
			return false, err
		}
		if mChanged {
			msg["content"] = next
			msgsChanged = true
		}
	}
	if msgsChanged {
		if err := compatibilitySet(body, "messages", messages); err != nil {
			return false, err
		}
		changed = true
	}
	return changed, nil
}

const toolFoldSeparators = "_.- \t\r\n"

func foldToolNameKey(name string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(name) {
		if !strings.ContainsRune(toolFoldSeparators, r) {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// resolveRestoredToolName maps an upstream wire tool name back to the client's
// declared tool name: exact match first, then stripped mcp_ prefix fallback,
// then unambiguous case-insensitive / separator-folded matching against values.
func resolveRestoredToolName(wireName string, reverse map[string]string) string {
	if len(reverse) == 0 || wireName == "" {
		return wireName
	}
	if original, ok := reverse[wireName]; ok && original != "" {
		return original
	}
	candidate := wireName
	if rest, ok := strings.CutPrefix(wireName, obfuscatedToolPrefix); ok && rest != "" {
		candidate = rest
	}
	lowerCandidate := strings.ToLower(candidate)
	foldCandidate := foldToolNameKey(candidate)
	exactMatch := ""
	caseMatch, caseAmbig := "", false
	foldMatch, foldAmbig := "", false
	for _, original := range reverse {
		if original == candidate {
			exactMatch = original
			break
		}
		if strings.ToLower(original) == lowerCandidate {
			if caseMatch != "" && caseMatch != original {
				caseAmbig = true
			} else {
				caseMatch = original
			}
		}
		if foldCandidate != "" && foldToolNameKey(original) == foldCandidate {
			if foldMatch != "" && foldMatch != original {
				foldAmbig = true
			} else {
				foldMatch = original
			}
		}
	}
	if exactMatch != "" {
		return exactMatch
	}
	if !caseAmbig && caseMatch != "" {
		return caseMatch
	}
	if !foldAmbig && foldMatch != "" {
		return foldMatch
	}
	return wireName
}

// marshalOrderedChatBody emits common OpenAI/WorkBuddy Chat fields in the order
// emitted by JS clients rather than Go's alphabetical map sort.
var orderedChatKeys = []string{
	"model", "messages", "tools", "tool_choice", "stream", "stream_options",
	"max_tokens", "temperature", "top_p", "reasoning_effort", "reasoning", "extra_vars",
}

func marshalOrderedChatBody(body map[string]json.RawMessage) ([]byte, error) {
	var buf bytes.Buffer
	buf.WriteByte('{')
	written := make(map[string]bool, len(body))
	first := true
	writeKey := func(k string) error {
		v, ok := body[k]
		if !ok {
			return nil
		}
		kj, err := json.Marshal(k)
		if err != nil {
			return err
		}
		if !first {
			buf.WriteByte(',')
		}
		first = false
		buf.Write(kj)
		buf.WriteByte(':')
		buf.Write(v)
		written[k] = true
		return nil
	}
	for _, k := range orderedChatKeys {
		if err := writeKey(k); err != nil {
			return nil, err
		}
	}
	rest := make([]string, 0, len(body))
	for k := range body {
		if !written[k] {
			rest = append(rest, k)
		}
	}
	sortStrings(rest)
	for _, k := range rest {
		if err := writeKey(k); err != nil {
			return nil, err
		}
	}
	buf.WriteByte('}')
	return buf.Bytes(), nil
}

func sortStrings(items []string) {
	for i := 1; i < len(items); i++ {
		for j := i; j > 0 && items[j] < items[j-1]; j-- {
			items[j], items[j-1] = items[j-1], items[j]
		}
	}
}
