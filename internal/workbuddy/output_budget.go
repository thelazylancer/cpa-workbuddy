package workbuddy

import (
	"encoding/json"
	"strconv"
	"strings"
)

const minOutputBudgetProbe = 16

var minBudgetByEffort = map[string]int64{
	"minimal": 4096,
	"low":     4096,
	"medium":  6144,
	"high":    8192,
	"xhigh":   12288,
	"max":     16384,
}

// ensureMinOutputBudget raises an explicit max_tokens that is too small for
// the active reasoning effort, capped by the model's catalog MaxOutputTokens.
// Probe-sized budgets (< 16), disabled thinking, and unknown catalogs stay untouched.
func ensureMinOutputBudget(body map[string]json.RawMessage, catalog *CatalogModel) {
	if body == nil || catalog == nil || catalog.MaxOutputTokens <= 0 {
		return
	}
	effort := strings.ToLower(strings.TrimSpace(compatibilityString(body["reasoning_effort"])))
	if effort == "" || effort == "none" || effort == "off" {
		return
	}
	floor := minBudgetByEffort[effort]
	if floor <= 0 {
		return
	}
	if catalog.MaxOutputTokens < floor {
		floor = catalog.MaxOutputTokens
	}
	raw, exists := body["max_tokens"]
	if !exists || !chatHasJSONValue(raw) {
		return
	}
	var cur int64
	if json.Unmarshal(raw, &cur) != nil {
		var text string
		if json.Unmarshal(raw, &text) != nil {
			return
		}
		parsed, err := strconv.ParseInt(strings.TrimSpace(text), 10, 64)
		if err != nil {
			return
		}
		cur = parsed
	}
	if cur < minOutputBudgetProbe || cur >= floor {
		return
	}
	if encoded, err := json.Marshal(floor); err == nil {
		body["max_tokens"] = encoded
	}
}
