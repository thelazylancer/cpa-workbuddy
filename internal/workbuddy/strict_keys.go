package workbuddy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
)

var credentialAliasGroups = []struct {
	name string
	keys []string
}{
	{name: "access_token", keys: []string{"access_token", "accesstoken"}},
	{name: "refresh_token", keys: []string{"refresh_token", "refreshtoken"}},
	{name: "uid", keys: []string{"uid", "user_id", "userid"}},
	{name: "enterprise_id", keys: []string{"enterprise_id", "enterpriseid"}},
}

// validateStrictJSONKeys rejects exact/case-insensitive duplicate keys and
// conflicting credential alias values inside the root object and nested
// auth/account/auth_raw objects. Identical alias values are allowed for
// backward compatibility with legacy mirrored credential exports.
func validateStrictJSONKeys(raw []byte) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil
	}
	return validateStrictObject(trimmed, "", 0)
}

func validateStrictObject(raw []byte, path string, depth int) error {
	if depth > 6 {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	tok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("invalid JSON object")
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return nil
	}
	seen := make(map[string]string)
	stringValues := make(map[string]string)
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return fmt.Errorf("invalid JSON key")
		}
		key, ok := keyTok.(string)
		if !ok {
			return fmt.Errorf("invalid JSON key")
		}
		low := strings.ToLower(key)
		if prev, dup := seen[low]; dup {
			label := key
			if path != "" {
				label = path + "." + key
			}
			if prev != key {
				return fmt.Errorf("conflicting case-variant JSON key %q (conflicts with %q)", label, prev)
			}
			return fmt.Errorf("duplicate JSON key %q", label)
		}
		seen[low] = key

		var val json.RawMessage
		if err := dec.Decode(&val); err != nil {
			return fmt.Errorf("invalid JSON value for key %q", key)
		}
		trimmedVal := bytes.TrimSpace(val)
		if len(trimmedVal) > 0 && trimmedVal[0] == '"' {
			var str string
			if json.Unmarshal(trimmedVal, &str) == nil {
				if trimmed := strings.TrimSpace(str); trimmed != "" {
					stringValues[low] = trimmed
				}
			}
		}
		if (low == "auth" || low == "account" || low == "auth_raw") && len(trimmedVal) > 0 && trimmedVal[0] == '{' {
			childPath := key
			if path != "" {
				childPath = path + "." + key
			}
			if err := validateStrictObject(trimmedVal, childPath, depth+1); err != nil {
				return err
			}
		}
	}
	for _, group := range credentialAliasGroups {
		var canonicalKey, canonicalVal string
		for _, alias := range group.keys {
			v, ok := stringValues[alias]
			if !ok {
				continue
			}
			if canonicalVal == "" {
				canonicalKey = seen[alias]
				canonicalVal = v
			} else if v != canonicalVal {
				loc := group.name
				if path != "" {
					loc = path + "." + group.name
				}
				return fmt.Errorf("conflicting credential alias values for %s (%q vs %q)", loc, canonicalKey, seen[alias])
			}
		}
	}
	return nil
}
