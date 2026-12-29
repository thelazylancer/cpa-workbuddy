package workbuddy

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sort"
	"strconv"
	"strings"
)

const maxToolCallIDLen = 64

// compactLongToolCallID deterministically shortens tool call IDs longer than
// 64 characters so OpenAI Responses-backed relays never reject them with 400.
func compactLongToolCallID(id string) string {
	if len(id) <= maxToolCallIDLen {
		return id
	}
	sum := sha256.Sum256([]byte(id))
	return "call_" + hex.EncodeToString(sum[:24])
}

// repairMissingToolCallIDs deterministically synthesizes missing/empty
// tool_calls[].id values, compacts >64-char IDs, and pairs matching trailing
// tool messages. Deterministic hashing preserves prompt cache prefixes.
func repairMissingToolCallIDs(messages []chatMessage) error {
	var pending []string
	for msgIdx, message := range messages {
		if message.role == "assistant" {
			raw := message.fields["tool_calls"]
			if !nonemptyChatValue(raw) {
				continue
			}
			var calls []map[string]json.RawMessage
			if json.Unmarshal(raw, &calls) != nil {
				continue
			}
			changed := false
			for callIdx, call := range calls {
				existing := strings.TrimSpace(compatibilityString(call["id"]))
				if existing != "" {
					if compact := compactLongToolCallID(existing); compact != existing {
						encoded, err := json.Marshal(compact)
						if err != nil {
							return failure("invalid_request", "cannot encode compacted tool call ID", 400)
						}
						call["id"] = encoded
						changed = true
					}
					continue
				}
				var fnName, fnArgs string
				var fn map[string]json.RawMessage
				if json.Unmarshal(call["function"], &fn) == nil && fn != nil {
					fnName = compatibilityString(fn["name"])
					fnArgs = compatibilityString(fn["arguments"])
				}
				seed := strconv.Itoa(msgIdx) + "." + strconv.Itoa(callIdx) + "\x00" + fnName + "\x00" + fnArgs
				sum := sha256.Sum256([]byte(seed))
				synth := "call_" + hex.EncodeToString(sum[:12])
				encoded, err := json.Marshal(synth)
				if err != nil {
					return failure("invalid_request", "cannot encode synthetic tool call ID", 400)
				}
				call["id"] = encoded
				pending = append(pending, synth)
				changed = true
			}
			if changed {
				encoded, err := json.Marshal(calls)
				if err != nil {
					return failure("invalid_request", "cannot encode repaired tool calls", 400)
				}
				message.fields["tool_calls"] = encoded
			}
			continue
		}
		if message.role == "tool" {
			existing := strings.TrimSpace(compatibilityString(message.fields["tool_call_id"]))
			if existing != "" {
				if compact := compactLongToolCallID(existing); compact != existing {
					encoded, err := json.Marshal(compact)
					if err != nil {
						return failure("invalid_request", "cannot encode compacted tool_call_id", 400)
					}
					message.fields["tool_call_id"] = encoded
				}
			} else if len(pending) > 0 {
				synth := pending[0]
				pending = pending[1:]
				encoded, err := json.Marshal(synth)
				if err != nil {
					return failure("invalid_request", "cannot encode synthetic tool_call_id", 400)
				}
				message.fields["tool_call_id"] = encoded
			}
		}
	}
	return nil
}

// fitChatTools keeps a request-local reversible namespace. Valid client names
// reserve their spelling before other names are assigned, independently of order.
func fitChatTools(body map[string]json.RawMessage, messages []chatMessage) (map[string]string, error) {
	if err := repairMissingToolCallIDs(messages); err != nil {
		return nil, err
	}
	invalid := func() error { return failure("invalid_request", "invalid Chat function tools or tool selection", 400) }
	var selection string
	functionChoice := false
	var allowedTools map[string]bool
	if raw, exists := body["tool_choice"]; exists {
		if json.Unmarshal(raw, &selection) != nil || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
			var choice struct {
				Type                   string `json:"type"`
				Name                   string `json:"name"`
				Mode                   string `json:"mode"`
				DisableParallelToolUse bool   `json:"disable_parallel_tool_use"`
				Function               struct {
					Name string `json:"name"`
				} `json:"function"`
				Tools []struct {
					Name     string `json:"name"`
					Function struct {
						Name string `json:"name"`
					} `json:"function"`
				} `json:"tools"`
			}
			if json.Unmarshal(raw, &choice) != nil {
				return nil, invalid()
			}
			if choice.DisableParallelToolUse {
				body["parallel_tool_calls"] = json.RawMessage("false")
			}
			switch strings.ToLower(strings.TrimSpace(choice.Type)) {
			case "none", "auto", "required":
				selection = strings.ToLower(strings.TrimSpace(choice.Type))
			case "any":
				selection = "required"
			case "tool":
				functionChoice = true
				selection = strings.TrimSpace(choice.Name)
				if selection == "" {
					selection = strings.TrimSpace(choice.Function.Name)
				}
				if selection == "" {
					return nil, invalid()
				}
			case "function":
				functionChoice = true
				selection = strings.TrimSpace(choice.Function.Name)
				if selection == "" {
					return nil, invalid()
				}
			case "allowed_tools":
				allowedTools = make(map[string]bool, len(choice.Tools))
				for _, t := range choice.Tools {
					name := strings.TrimSpace(t.Name)
					if name == "" {
						name = strings.TrimSpace(t.Function.Name)
					}
					if name != "" {
						allowedTools[name] = true
					}
				}
				mode := strings.ToLower(strings.TrimSpace(choice.Mode))
				switch mode {
				case "", "auto":
					selection = "auto"
				case "required", "any":
					selection = "required"
				default:
					return nil, invalid()
				}
			default:
				return nil, invalid()
			}
		}
	}
	if functionChoice && (strings.EqualFold(selection, "none") || selection == "auto" || selection == "required") {
		return nil, failure("invalid_request", "the selected function name conflicts with a WorkBuddy tool selection keyword", 400)
	}
	if legacy := body["function_call"]; nonemptyChatValue(legacy) {
		var value string
		if json.Unmarshal(legacy, &value) != nil || !strings.EqualFold(strings.TrimSpace(value), "none") {
			return nil, failure("unsupported_feature", "legacy function calls are not supported", 400)
		}
		selection = "none"
	}
	if strings.EqualFold(strings.TrimSpace(selection), "none") {
		for _, key := range []string{"tools", "functions", "tool_choice", "function_call", "parallel_tool_calls"} {
			delete(body, key)
		}
		return nil, nil
	}
	if nonemptyChatValue(body["functions"]) {
		return nil, failure("unsupported_feature", "legacy function definitions are not supported", 400)
	}
	var tools []map[string]json.RawMessage
	if raw, exists := body["tools"]; exists && !bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		if json.Unmarshal(raw, &tools) != nil {
			return nil, invalid()
		}
	}
	if allowedTools != nil && len(tools) > 0 {
		filtered := make([]map[string]json.RawMessage, 0, len(tools))
		for _, tool := range tools {
			var function map[string]json.RawMessage
			var name string
			if json.Unmarshal(tool["function"], &function) == nil && function != nil && json.Unmarshal(function["name"], &name) == nil && allowedTools[name] {
				filtered = append(filtered, tool)
			}
		}
		tools = filtered
		encoded, err := json.Marshal(tools)
		if err != nil {
			return nil, invalid()
		}
		body["tools"] = encoded
	}
	if len(tools) == 0 {
		if _, exists := body["tool_choice"]; exists {
			if selection != "auto" && selection != "required" {
				return nil, invalid()
			}
			body["tool_choice"] = json.RawMessage(`"` + selection + `"`)
		}
		return nil, nil
	}
	functions := make([]map[string]json.RawMessage, len(tools))
	originals := make([]string, len(tools))
	forward, reverse := make(map[string]string), make(map[string]string)
	taken := make(map[string]bool)
	var unsafe []string
	changed := false
	for i, tool := range tools {
		var kind, name string
		var function map[string]json.RawMessage
		if raw, exists := tool["type"]; exists {
			if json.Unmarshal(raw, &kind) != nil || kind != "function" {
				return nil, invalid()
			}
		} else if tool != nil {
			tool["type"] = json.RawMessage(`"function"`)
			changed = true
		}
		if json.Unmarshal(tool["function"], &function) != nil || function == nil || json.Unmarshal(function["name"], &name) != nil || name == "" {
			return nil, invalid()
		}
		if _, exists := forward[name]; exists {
			return nil, invalid()
		}
		functions[i], originals[i] = function, name
		forward[name] = name
		if safeChatToolName(name) {
			taken[name] = true
		} else {
			unsafe = append(unsafe, name)
		}
	}
	sort.Strings(unsafe)
	for _, name := range unsafe {
		var base strings.Builder
		for _, r := range name {
			if safeChatToolRune(r) {
				base.WriteRune(r)
			} else {
				base.WriteByte('_')
			}
		}
		candidate := base.String()
		for n := 2; taken[candidate]; n++ {
			candidate = base.String() + "_" + strconv.Itoa(n)
		}
		taken[candidate] = true
		forward[name], reverse[candidate] = candidate, name
	}
	for i, function := range functions {
		functionChanged := false
		if safe := forward[originals[i]]; safe != originals[i] {
			encoded, err := json.Marshal(safe)
			if err != nil {
				return nil, invalid()
			}
			function["name"] = encoded
			functionChanged = true
		}
		raw := function["parameters"]
		fitted, err := normalizeToolSchema(raw)
		if err != nil {
			return nil, err
		}
		if !bytes.Equal(fitted, raw) {
			function["parameters"] = fitted
			functionChanged = true
		}
		if functionChanged {
			encoded, err := json.Marshal(function)
			if err != nil {
				return nil, invalid()
			}
			tools[i]["function"] = encoded
			changed = true
		}
	}
	if changed {
		encoded, err := json.Marshal(tools)
		if err != nil {
			return nil, invalid()
		}
		body["tools"] = encoded
	}
	if _, exists := body["tool_choice"]; exists {
		if selection != "auto" && selection != "required" {
			safe, exists := forward[selection]
			if !exists {
				return nil, invalid()
			}
			selection = safe
		}
		encoded, err := json.Marshal(selection)
		if err != nil {
			return nil, invalid()
		}
		body["tool_choice"] = encoded
	}
	if len(reverse) == 0 {
		return nil, nil
	}
	for _, message := range messages {
		if raw := message.fields["tool_calls"]; nonemptyChatValue(raw) {
			var calls []map[string]json.RawMessage
			if json.Unmarshal(raw, &calls) != nil {
				return nil, invalid()
			}
			changedCalls := false
			for _, call := range calls {
				var function map[string]json.RawMessage
				var name string
				if json.Unmarshal(call["function"], &function) != nil || function == nil || json.Unmarshal(function["name"], &name) != nil {
					return nil, invalid()
				}
				if safe, exists := forward[name]; exists && safe != name {
					encoded, err := json.Marshal(safe)
					if err != nil {
						return nil, invalid()
					}
					function["name"] = encoded
					encoded, err = json.Marshal(function)
					if err != nil {
						return nil, invalid()
					}
					call["function"] = encoded
					changedCalls = true
				}
			}
			if changedCalls {
				encoded, err := json.Marshal(calls)
				if err != nil {
					return nil, invalid()
				}
				message.fields["tool_calls"] = encoded
			}
		}
		if message.role == "tool" {
			var name string
			if raw, exists := message.fields["name"]; exists {
				if json.Unmarshal(raw, &name) != nil {
					return nil, invalid()
				}
				if safe, exists := forward[name]; exists {
					encoded, err := json.Marshal(safe)
					if err != nil {
						return nil, invalid()
					}
					message.fields["name"] = encoded
				}
			}
		}
	}
	return reverse, nil
}

func safeChatToolName(name string) bool {
	if name == "" {
		return false
	}
	for _, r := range name {
		if !safeChatToolRune(r) {
			return false
		}
	}
	return true
}

func safeChatToolRune(r rune) bool {
	return r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '_' || r == '-'
}
