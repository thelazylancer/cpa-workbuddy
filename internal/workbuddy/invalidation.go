package workbuddy

import (
	"encoding/json"
	"net/http"
	"regexp"
	"strings"
)

var bearerErrorParamRE = regexp.MustCompile(`(?i)(?:^|[ ,])error\s*=\s*"([^"]+)"(?:\s*,|\s*$)`)

// bearerErrorFromHeaders extracts an explicit RFC 6750 Bearer error token from
// WWW-Authenticate headers when present.
func bearerErrorFromHeaders(headers map[string][]string) string {
	for key, values := range headers {
		if !strings.EqualFold(key, "WWW-Authenticate") {
			continue
		}
		for _, value := range values {
			scheme, _, found := strings.Cut(strings.TrimSpace(value), " ")
			if !found || !strings.EqualFold(scheme, "Bearer") {
				continue
			}
			m := bearerErrorParamRE.FindStringSubmatch(value)
			if len(m) < 2 {
				continue
			}
			switch strings.ToLower(strings.TrimSpace(m[1])) {
			case "invalid_token":
				return "invalid_token"
			case "token_expired":
				return "token_expired"
			case "token_revoked", "revoked":
				return "revoked"
			case "invalid_grant":
				return "invalid_grant"
			}
		}
	}
	return ""
}

// isHTMLDocumentPrefix reports whether body starts with an HTML document root
// after trimming whitespace and skipping up to 8 leading HTML comments.
func isHTMLDocumentPrefix(body []byte) bool {
	s := strings.TrimSpace(string(body))
	for range 8 {
		if !strings.HasPrefix(s, "<!--") {
			break
		}
		end := strings.Index(s[4:], "-->")
		if end < 0 {
			return false
		}
		s = strings.TrimSpace(s[4+end+3:])
	}
	low := strings.ToLower(s)
	return strings.HasPrefix(low, "<!doctype html") || strings.HasPrefix(low, "<html")
}

// isAuthGatewayUnavailable detects reverse-proxy/APISIX HTML 401/403 responses
// that indicate an upstream auth gateway outage rather than a revoked credential.
// An explicit WWW-Authenticate Bearer error header takes precedence.
func isAuthGatewayUnavailable(status int, headers map[string][]string, body []byte) bool {
	if status != http.StatusUnauthorized && status != http.StatusForbidden {
		return false
	}
	if bearerErrorFromHeaders(headers) != "" {
		return false
	}
	if isHTMLDocumentPrefix(body) {
		return true
	}
	ct := strings.ToLower(chatHeader(headers, "Content-Type"))
	if !strings.Contains(ct, "text/html") {
		return false
	}
	low := strings.ToLower(string(body))
	return strings.Contains(low, "<!doctype html") ||
		strings.Contains(low, "<html") ||
		strings.Contains(low, "openresty") ||
		strings.Contains(low, "apisix") ||
		strings.Contains(low, "authorization required")
}

var deadSessionRefreshPhrases = []string{
	"offline user session not found",
	"session expired",
	"session is not active",
	"session inactive",
	"invalid session",
	"session not found",
	"refresh token expired",
	"refresh token is expired",
	"refresh token invalid",
	"invalid refresh token",
	"refresh token not found",
	"token is not active",
	"token not active",
	"refresh_token_expired",
}

func isDeadSessionRefreshMessage(text string) bool {
	low := strings.ToLower(strings.TrimSpace(text))
	if low == "" {
		return false
	}
	for _, phrase := range deadSessionRefreshPhrases {
		if strings.Contains(low, phrase) {
			return true
		}
	}
	return false
}

func authenticationReason(status int, headers map[string][]string, body []byte) string {
	if status < 400 || status >= 500 {
		return ""
	}
	if status == http.StatusNotFound || status == http.StatusMethodNotAllowed || status == http.StatusRequestTimeout {
		return ""
	}
	if bearerErr := bearerErrorFromHeaders(headers); bearerErr != "" {
		switch bearerErr {
		case "revoked":
			return "revoked"
		case "invalid_grant":
			return "invalid_grant"
		case "invalid_token", "token_expired":
			if status == http.StatusUnauthorized {
				return "invalid_token"
			}
		}
	}
	var response struct {
		Code               json.RawMessage `json:"code"`
		Error              json.RawMessage `json:"error"`
		Msg                string          `json:"msg"`
		Message            string          `json:"message"`
		ErrorDescription   string          `json:"error_description"`
		ExternalRevocation bool            `json:"externalRevocation"`
	}
	if json.Unmarshal(body, &response) != nil {
		if (status == http.StatusBadRequest || status == http.StatusUnauthorized || status == http.StatusForbidden) && isDeadSessionRefreshMessage(string(body)) {
			return "invalid_grant"
		}
		return ""
	}
	if response.ExternalRevocation {
		return "revoked"
	}
	if status == 401 && (string(response.Code) == "12153" || string(response.Code) == `"12153"`) {
		return "invalid_grant"
	}
	var name string
	var nestedMsg string
	if json.Unmarshal(response.Error, &name) != nil {
		var detail struct {
			Type    string `json:"type"`
			Code    string `json:"code"`
			Message string `json:"message"`
			Msg     string `json:"msg"`
		}
		if json.Unmarshal(response.Error, &detail) == nil {
			name = detail.Code
			if name == "" {
				name = detail.Type
			}
			nestedMsg = detail.Message
			if nestedMsg == "" {
				nestedMsg = detail.Msg
			}
		}
	} else {
		nestedMsg = name
	}
	switch name {
	case "invalid_grant":
		return "invalid_grant"
	case "revoked", "token_revoked":
		return "revoked"
	case "invalid_token":
		if status == 401 {
			return "invalid_token"
		}
	}
	if status == http.StatusBadRequest || status == http.StatusUnauthorized || status == http.StatusForbidden {
		for _, candidate := range [...]string{response.Msg, response.Message, response.ErrorDescription, nestedMsg} {
			if isDeadSessionRefreshMessage(candidate) {
				return "invalid_grant"
			}
		}
	}
	return ""
}
