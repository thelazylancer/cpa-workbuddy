package workbuddy

import (
	"encoding/json"
	"strings"
)

const (
	kimiInlineMaxDepth = 64
	kimiInlineBudget   = 10000
)

// inlineKimiToolRefs expands local #/$defs/... references inside tool schemas
// for domestic Kimi models (which reject $ref/#/$defs in parameters).
// Other sites and models return immediately with zero allocations.
func inlineKimiToolRefs(body map[string]json.RawMessage, siteID, model string) {
	if siteID != "workbuddy" || !strings.HasPrefix(strings.ToLower(strings.TrimPrefix(model, "cn:")), "kimi") {
		return
	}
	rawTools := body["tools"]
	if len(rawTools) == 0 {
		return
	}
	var tools []map[string]any
	if json.Unmarshal(rawTools, &tools) != nil || len(tools) == 0 {
		return
	}
	changed := false
	budget := kimiInlineBudget
	for _, tool := range tools {
		fn, ok := tool["function"].(map[string]any)
		if !ok {
			continue
		}
		params, ok := fn["parameters"].(map[string]any)
		if !ok {
			continue
		}
		defs, _ := params["$defs"].(map[string]any)
		if len(defs) == 0 {
			continue
		}
		inlined := inlineKimiSchemaNode(params, defs, map[string]bool{}, 0, &budget)
		if budget <= 0 {
			return
		}
		if m, ok := inlined.(map[string]any); ok {
			fn["parameters"] = m
			changed = true
		}
	}
	if !changed {
		return
	}
	if encoded, err := json.Marshal(tools); err == nil {
		body["tools"] = encoded
	}
}

func inlineKimiSchemaNode(node any, defs map[string]any, seen map[string]bool, depth int, budget *int) any {
	if *budget <= 0 {
		return nil
	}
	*budget--
	if depth > kimiInlineMaxDepth {
		return map[string]any{}
	}
	switch v := node.(type) {
	case []any:
		out := make([]any, len(v))
		for i, item := range v {
			if *budget <= 0 {
				break
			}
			out[i] = inlineKimiSchemaNode(item, defs, seen, depth+1, budget)
		}
		return out
	case map[string]any:
		if ref, ok := v["$ref"].(string); ok && strings.HasPrefix(ref, "#/$defs/") {
			name := strings.TrimPrefix(ref, "#/$defs/")
			name = strings.ReplaceAll(strings.ReplaceAll(name, "~1", "/"), "~0", "~")
			if seen[name] {
				return map[string]any{}
			}
			target, ok := defs[name]
			if !ok {
				return map[string]any{"type": "object"}
			}
			next := make(map[string]bool, len(seen)+1)
			for k, val := range seen {
				next[k] = val
			}
			next[name] = true
			return inlineKimiSchemaNode(target, defs, next, depth+1, budget)
		}
		out := make(map[string]any, len(v))
		for k, val := range v {
			if *budget <= 0 {
				break
			}
			if k != "$defs" && k != "$schema" {
				out[k] = inlineKimiSchemaNode(val, defs, seen, depth+1, budget)
			}
		}
		return out
	default:
		return node
	}
}
