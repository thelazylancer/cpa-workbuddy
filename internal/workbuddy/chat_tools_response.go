package workbuddy

import (
	"encoding/json"
	"sort"
	"strings"
)

type chatToolCall struct {
	id        string
	name      strings.Builder
	kind      string
	arguments strings.Builder
}

func (choice *chatChoice) addToolDeltas(raw json.RawMessage, names map[string]string, aggregate bool, size *int) (json.RawMessage, bool, error) {
	malformed := func() error {
		return failure("upstream_stream_malformed", "WorkBuddy returned invalid tool call fragments", 502)
	}
	var deltas []map[string]json.RawMessage
	if json.Unmarshal(raw, &deltas) != nil {
		return nil, false, malformed()
	}
	if len(deltas) == 0 {
		return raw, false, nil
	}
	if choice.finished {
		return nil, false, malformed()
	}
	if choice.tools == nil {
		choice.tools = make(map[int]*chatToolCall)
	}
	seen := make(map[int]bool, len(deltas))
	changed := false
	for _, delta := range deltas {
		var index int
		if value, exists := delta["index"]; !exists || !chatHasJSONValue(value) || json.Unmarshal(value, &index) != nil || index < 0 || seen[index] {
			return nil, false, malformed()
		}
		seen[index] = true
		call := choice.tools[index]
		isNew := call == nil
		if isNew {
			call = &chatToolCall{}
			choice.tools[index] = call
			*size += 128
		}
		for _, field := range []struct {
			key    string
			target *string
		}{{"id", &call.id}, {"type", &call.kind}} {
			if value, exists := delta[field.key]; exists {
				if !chatHasJSONValue(value) {
					continue
				}
				var text string
				if json.Unmarshal(value, &text) != nil {
					return nil, false, malformed()
				}
				if text == "" {
					if field.key == "id" && *field.target != "" {
						// Prevent continuation empty id:"" from wiping client's stored ID.
						delete(delta, "id")
						changed = true
					}
					continue
				}
				if *field.target != "" && *field.target != text {
					return nil, false, malformed()
				}
				if *field.target == "" {
					*size += chatEncodedTextSize(text)
					*field.target = text
				}
			}
		}
		if isNew && call.id == "" {
			synth := syntheticToolCallID()
			call.id = synth
			*size += chatEncodedTextSize(synth)
			if encoded, err := json.Marshal(synth); err == nil {
				delta["id"] = encoded
				changed = true
			}
			if call.kind == "" {
				call.kind = "function"
				delta["type"] = json.RawMessage(`"function"`)
				changed = true
			}
		}
		if call.kind != "" && call.kind != "function" {
			return nil, false, malformed()
		}
		if value, exists := delta["function"]; exists && chatHasJSONValue(value) {
			var fn map[string]json.RawMessage
			functionChanged := false
			if json.Unmarshal(value, &fn) != nil || fn == nil {
				return nil, false, malformed()
			}
			if value, exists := fn["name"]; exists {
				var name string
				if json.Unmarshal(value, &name) != nil {
					return nil, false, malformed()
				}
				if name != "" {
					*size += chatEncodedTextSize(name)
					call.name.WriteString(name)
				} else if call.name.Len() > 0 {
					delete(fn, "name")
					changed, functionChanged = true, true
				}
				if len(names) > 0 {
					delete(fn, "name")
					changed, functionChanged = true, true
				}
			}
			if value, exists := fn["arguments"]; exists && chatHasJSONValue(value) {
				var text string
				if json.Unmarshal(value, &text) != nil {
					return nil, false, malformed()
				}
				if aggregate {
					*size += chatEncodedTextSize(text)
					if *size > chatAggregateLimit {
						return nil, false, failure("upstream_stream_too_large", "WorkBuddy tool arguments exceeded the response limit", 502)
					}
					call.arguments.WriteString(text)
				}
			}
			if functionChanged {
				encoded, err := json.Marshal(fn)
				if err != nil {
					return nil, false, malformed()
				}
				delta["function"] = encoded
			}
		}
		if *size > chatAggregateLimit {
			return nil, false, failure("upstream_stream_too_large", "WorkBuddy tool calls exceeded the response limit", 502)
		}
	}
	if !changed {
		return raw, false, nil
	}
	encoded, err := json.Marshal(deltas)
	if err != nil {
		return nil, false, malformed()
	}
	return encoded, true, nil
}

func isTruncatedToolArguments(raw string) bool {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return false
	}
	return !json.Valid([]byte(trimmed))
}

func (choice *chatChoice) hasTruncatedTools() bool {
	for _, call := range choice.tools {
		if isTruncatedToolArguments(call.arguments.String()) {
			return true
		}
	}
	return false
}

func (choice *chatChoice) completeTools() bool {
	if len(choice.tools) == 0 {
		return true
	}
	seen := make(map[string]bool, len(choice.tools))
	for _, call := range choice.tools {
		if call.id == "" || call.name.Len() == 0 || seen[call.id] {
			return false
		}
		seen[call.id] = true
	}
	return true
}

func (choice *chatChoice) aggregatedTools(names map[string]string) []map[string]any {
	indexes := make([]int, 0, len(choice.tools))
	for index := range choice.tools {
		indexes = append(indexes, index)
	}
	sort.Ints(indexes)
	calls := make([]map[string]any, 0, len(indexes))
	for _, index := range indexes {
		call := choice.tools[index]
		name := resolveRestoredToolName(call.name.String(), names)
		calls = append(calls, map[string]any{"id": call.id, "type": "function", "function": map[string]string{"name": name, "arguments": call.arguments.String()}})
	}
	return calls
}

// Names may themselves be fragmented. Publish the complete client spelling at
// the finish boundary; arguments keep flowing while the spelling is collected.
func (choice *chatChoice) finishToolNames(delta map[string]json.RawMessage, names map[string]string) error {
	if len(names) == 0 || len(choice.tools) == 0 {
		return nil
	}
	malformed := func() error {
		return failure("upstream_stream_malformed", "WorkBuddy returned invalid tool call fragments", 502)
	}
	var calls []map[string]json.RawMessage
	if raw := delta["tool_calls"]; chatHasJSONValue(raw) && json.Unmarshal(raw, &calls) != nil {
		return malformed()
	}
	byIndex := make(map[int]map[string]json.RawMessage, len(choice.tools))
	for _, call := range calls {
		var index int
		if json.Unmarshal(call["index"], &index) != nil {
			return malformed()
		}
		byIndex[index] = call
	}
	indexes := make([]int, 0, len(choice.tools))
	for index := range choice.tools {
		indexes = append(indexes, index)
	}
	sort.Ints(indexes)
	for _, index := range indexes {
		call := byIndex[index]
		if call == nil {
			encoded, err := json.Marshal(index)
			if err != nil {
				return malformed()
			}
			call = map[string]json.RawMessage{"index": encoded}
			calls = append(calls, call)
		}
		function := make(map[string]json.RawMessage)
		if raw := call["function"]; chatHasJSONValue(raw) && json.Unmarshal(raw, &function) != nil {
			return malformed()
		}
		name := resolveRestoredToolName(choice.tools[index].name.String(), names)
		encoded, err := json.Marshal(name)
		if err != nil {
			return malformed()
		}
		function["name"] = encoded
		encoded, err = json.Marshal(function)
		if err != nil {
			return malformed()
		}
		call["function"] = encoded
	}
	encoded, err := json.Marshal(calls)
	if err != nil {
		return malformed()
	}
	delta["tool_calls"] = encoded
	return nil
}
