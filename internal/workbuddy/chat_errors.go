package workbuddy

import (
	"bytes"
	"encoding/json"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

var (
	logURLCredsRE = regexp.MustCompile(`(https?://)[^/@\s]+:[^/@\s]+@`)
	logIPv4RE     = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	logIPv6RE     = regexp.MustCompile(`\[[0-9a-fA-F:]+\]`)
)

// truncateUTF8 caps s to at most maxBytes bytes without splitting a UTF-8 rune.
func truncateUTF8(s string, maxBytes int) string {
	if maxBytes <= 0 || len(s) <= maxBytes {
		return s
	}
	end := maxBytes
	for end > 0 && !utf8.RuneStart(s[end]) {
		end--
	}
	return s[:end]
}

// sanitizeLogError masks embedded URL credentials and IP literals, collapses
// multiline bodies/whitespace onto one line, and truncates on a UTF-8 boundary
// before persisting transport or upstream failure details into request history.
func sanitizeLogError(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	s = logURLCredsRE.ReplaceAllString(s, `${1}***@`)
	s = logIPv4RE.ReplaceAllString(s, "[ip]")
	s = logIPv6RE.ReplaceAllString(s, "[ip6]")
	s = strings.Join(strings.Fields(s), " ")
	return truncateUTF8(s, 400)
}

const (
	chatErrorLimit = 64 << 10

	// chatQuotaResetLimit caps body-derived cooldown hints at 7 days so
	// weekly resets (e.g. 6004) are preserved while corrupt values cannot
	// park a model indefinitely.
	chatQuotaResetLimit = 7 * 24 * time.Hour
)

var legacyUnquoted11128RE = regexp.MustCompile(`(:\s*)11-128(\s*[,}])`)

// normalizeLegacyUnquotedCode quotes legacy unquoted `"code": 11-128` tokens
// only when the resulting document becomes valid JSON.
func normalizeLegacyUnquotedCode(body []byte) []byte {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 || trimmed[0] != '{' || json.Valid(trimmed) {
		return body
	}
	if !legacyUnquoted11128RE.Match(trimmed) {
		return body
	}
	fixed := legacyUnquoted11128RE.ReplaceAll(trimmed, []byte(`${1}"11-128"${2}`))
	if json.Valid(fixed) {
		return fixed
	}
	return body
}

type upstreamFailure struct {
	codes                 []string
	envelopeText          string
	channelCheckConfirmed bool
	contentBlocked        bool
	ambiguous11128        bool
	resetAt               int64
	retryAfter            string
	noRetry               bool
}

func extractEnvelopeTextField(raw json.RawMessage) string {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || bytes.Equal(raw, []byte("null")) {
		return ""
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return strings.TrimSpace(s)
	}
	var m map[string]string
	if json.Unmarshal(raw, &m) == nil && len(m) > 0 {
		var parts []string
		for _, k := range [...]string{"zh", "zh-CN", "zh_CN", "en", "en-US"} {
			if v := strings.TrimSpace(m[k]); v != "" {
				parts = append(parts, v)
			}
		}
		if len(parts) == 0 {
			for _, v := range m {
				if t := strings.TrimSpace(v); t != "" {
					parts = append(parts, t)
				}
			}
		}
		return strings.Join(parts, " ")
	}
	return ""
}

func isChannelPhrase(text string) bool {
	lower := strings.ToLower(text)
	return strings.Contains(text, "渠道校验") ||
		strings.Contains(text, "渠道校驗") ||
		strings.Contains(lower, "channel verification") ||
		strings.Contains(lower, "official client") ||
		strings.Contains(lower, "unapproved channel") ||
		strings.Contains(lower, "illegal api invocation")
}

func isContentBlockedPhrase(text string) bool {
	return strings.Contains(strings.ToLower(text), "blocked by security policy")
}

func readUpstreamRetryAfter(value map[string]json.RawMessage) string {
	for _, name := range [...]string{"retry_after", "retryAfter"} {
		raw := value[name]
		if len(raw) == 0 {
			continue
		}
		var text string
		if json.Unmarshal(raw, &text) != nil {
			text = strings.Trim(strings.TrimSpace(string(raw)), `"`)
		}
		if safe := safeRetryAfter(text); safe != "" {
			return safe
		}
	}
	return ""
}

func readUpstreamFailure(body []byte) upstreamFailure {
	body = normalizeLegacyUnquotedCode(body)
	var result upstreamFailure
	var envParts []string
	unwrappedMsg := false
	var visit func(json.RawMessage, int)
	visit = func(raw json.RawMessage, depth int) {
		if depth > 8 {
			return
		}
		var value map[string]json.RawMessage
		if json.Unmarshal(raw, &value) != nil || value == nil {
			var text string
			if json.Unmarshal(raw, &text) == nil {
				if code, _, ok := strings.Cut(text, ":"); ok && upstreamCodeValue(code) {
					result.codes = append(result.codes, code)
				}
			}
			return
		}
		var nodeCodes []string
		for _, name := range [...]string{"internal_code", "code", "errCode", "error_code", "type"} {
			var code string
			if json.Unmarshal(value[name], &code) != nil {
				var number json.Number
				if json.Unmarshal(value[name], &number) == nil {
					code = number.String()
				}
			}
			if upstreamCodeValue(code) {
				result.codes = append(result.codes, code)
				nodeCodes = append(nodeCodes, code)
			}
		}
		var nodeParts []string
		for _, field := range [...]string{"msg", "message", "error_description", "displayMsg", "displayTips"} {
			if txt := extractEnvelopeTextField(value[field]); txt != "" {
				nodeParts = append(nodeParts, txt)
				envParts = append(envParts, txt)
			}
		}
		nodeText := strings.Join(nodeParts, " ")
		nodeLow := strings.ToLower(nodeText)
		has11128 := slices.Contains(nodeCodes, "11128") || slices.Contains(nodeCodes, "11-128")
		if slices.Contains(nodeCodes, "content_blocked") || (has11128 && isContentBlockedPhrase(nodeText)) {
			result.contentBlocked = true
		} else if slices.Contains(nodeCodes, "channel_check_rejected") || (has11128 && isChannelPhrase(nodeText)) {
			result.channelCheckConfirmed = true
		} else if has11128 && !strings.Contains(nodeLow, "conversation id missing") {
			result.ambiguous11128 = true
		}
		if result.resetAt == 0 {
			result.resetAt = upstreamResetAt(value)
		}
		if result.retryAfter == "" {
			result.retryAfter = readUpstreamRetryAfter(value)
		}
		if rawPolicy, ok := value["retry_policy"]; ok {
			var policy struct {
				Retry      *bool           `json:"retry"`
				RetryAfter json.RawMessage `json:"retry_after"`
			}
			if json.Unmarshal(rawPolicy, &policy) == nil {
				if !result.noRetry && policy.Retry != nil && !*policy.Retry {
					result.noRetry = true
				}
				if result.retryAfter == "" && len(policy.RetryAfter) > 0 {
					var text string
					if json.Unmarshal(policy.RetryAfter, &text) != nil {
						text = strings.Trim(strings.TrimSpace(string(policy.RetryAfter)), `"`)
					}
					if safe := safeRetryAfter(text); safe != "" {
						result.retryAfter = safe
					}
				}
			}
		}
		// Allow a single layer of embedded JSON unwrapping inside message/msg
		// strings (e.g. `{"code":"14003","msg":"Model busy.","retry_after":60}`).
		if !unwrappedMsg {
			for _, field := range [...]string{"message", "msg"} {
				var text string
				if json.Unmarshal(value[field], &text) == nil {
					trimmed := strings.TrimSpace(text)
					if len(trimmed) > 1 && trimmed[0] == '{' && json.Valid([]byte(trimmed)) {
						unwrappedMsg = true
						visit(json.RawMessage(trimmed), depth+1)
						break
					}
				}
			}
		}
		visit(value["error"], depth+1)
		visit(value["data"], depth+1)
	}
	visit(body, 0)
	result.envelopeText = strings.Join(envParts, " ")
	// Resolve mutually exclusive classification when nested envelopes carry both.
	if result.contentBlocked {
		result.channelCheckConfirmed = false
		result.ambiguous11128 = false
	} else if result.channelCheckConfirmed {
		result.ambiguous11128 = false
	}
	return result
}

// upstreamResetAt reads a reset deadline (epoch seconds) from a JSON object.
// A numeric field is authoritative; a numeric string is accepted because some
// upstream responses stringify numbers. Anything else is ignored.
func upstreamResetAt(value map[string]json.RawMessage) int64 {
	for _, name := range [...]string{"resetAt", "reset_at"} {
		raw := value[name]
		if len(raw) == 0 {
			continue
		}
		var text string
		if json.Unmarshal(raw, &text) != nil {
			text = strings.Trim(strings.TrimSpace(string(raw)), "\"")
		}
		if seconds, err := strconv.ParseInt(strings.TrimSpace(text), 10, 64); err == nil && seconds > 0 {
			return seconds
		}
	}
	return 0
}

func upstreamCodeValue(value string) bool {
	if len(value) == 0 || len(value) > 64 {
		return false
	}
	for _, c := range value {
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-' || c == '.' {
			continue
		}
		return false
	}
	return true
}

func (e upstreamFailure) has(code string) bool {
	return slices.Contains(e.codes, code)
}

// resetDeadline converts the parsed resetAt into an absolute deadline. A zero
// time means the response carried no usable hint.
func (e upstreamFailure) resetDeadline() time.Time {
	if e.resetAt <= 0 {
		return time.Time{}
	}
	return time.Unix(e.resetAt, 0)
}

// retryAfterUntil renders the remaining cooldown until deadline as whole
// seconds. An elapsed or far-future deadline yields "" so callers fall back
// to response headers or host defaults.
func retryAfterUntil(deadline, now time.Time) string {
	if deadline.IsZero() || !deadline.After(now) {
		return ""
	}
	remaining := deadline.Sub(now)
	if remaining > chatQuotaResetLimit {
		return ""
	}
	seconds := int64(remaining / time.Second)
	if remaining%time.Second != 0 {
		seconds++
	}
	if seconds <= 0 || seconds > int64(chatQuotaResetLimit/time.Second) {
		return ""
	}
	return strconv.FormatInt(seconds, 10)
}

func chatCorrectionSignals(status int, body []byte) (refused, afterTools bool) {
	if status != http.StatusBadRequest {
		return false, false
	}
	text := strings.ToLower(string(body))
	detail := readUpstreamFailure(body)
	if !detail.contentBlocked {
		refused = detail.channelCheckConfirmed || detail.ambiguous11128 ||
			(detail.envelopeText == "" && (channelCheckCodeRE.Match(body) || strings.Contains(text, "unapproved channel") || strings.Contains(text, "illegal api invocation")))
	}
	afterTools = detail.has("11153") || strings.Contains(text, "must end with a user message")
	return refused, afterTools
}

var rateExceededRE = regexp.MustCompile(`(?i)\brate (?:is |was |has been )?exceeded\b|\bexceed(?:ed|s|ing)? (?:the |your )?(?:\w+ ){0,2}rate\b`)

func is11140RateLimitOnly(text string) bool {
	hasRateLimit := strings.Contains(text, "rate limit") ||
		strings.Contains(text, "too many requests") ||
		strings.Contains(text, "throttl") ||
		strings.Contains(text, "频率") ||
		strings.Contains(text, "限流") ||
		strings.Contains(text, "请求过于频繁") ||
		rateExceededRE.MatchString(text)
	if !hasRateLimit {
		return false
	}
	hasRestriction := strings.Contains(text, "restricted") ||
		strings.Contains(text, "unusual activity") ||
		strings.Contains(text, "异常行为") ||
		strings.Contains(text, "異常行為") ||
		strings.Contains(text, "suspended") ||
		strings.Contains(text, "disabled") ||
		strings.Contains(text, "banned") ||
		strings.Contains(text, "封禁") ||
		strings.Contains(text, "限制")
	return !hasRestriction
}

func chatHTTPFailure(status int, headers map[string][]string, body []byte) *Error {
	if status < 400 || status > 599 {
		status = http.StatusBadGateway
	}
	now := time.Now()
	upstream := readUpstreamFailure(body)
	text := strings.ToLower(string(body))
	code, message := "upstream_http_failed", "WorkBuddy request failed"
	matched := ""
	credentialScoped := false
	switch {
	case upstream.has("10085"):
		code, message, status, matched = "client_version_rejected", "WorkBuddy rejected the client version", http.StatusBadGateway, "10085"
	case upstream.has("11140") && is11140RateLimitOnly(text):
		code, message, status, matched = "transient_rate_limit", "WorkBuddy rate limit exceeded", http.StatusTooManyRequests, "11140"
		credentialScoped = false
	case upstream.has("11140") || strings.Contains(text, "account has been restricted due to unusual activity") || strings.Contains(text, "账号存在异常行为") || strings.Contains(text, "帳號存在異常行為"):
		// Account restriction applies across every model on this credential;
		// mark it credential-scoped and back off for 24h unless upstream
		// specifies a Retry-After hint.
		code, message, matched = "account_restricted", "WorkBuddy restricted this account; account review is required", "11140"
		credentialScoped = true
	case upstream.has("14018") || strings.Contains(text, "credits exhausted") || strings.Contains(text, "额度已用尽"):
		// Credit packages are account-wide, so the refusal applies to every
		// model on the credential until balance or subscription is restored.
		code, message, matched = "credit_package_exhausted", "WorkBuddy requires an active credit package with available balance", "14018"
		credentialScoped = true
	case upstream.has("11159") || messagesSignatureRejected(body):
		code, message, matched = "thinking_signature_rejected", "WorkBuddy rejected a Messages thinking signature", "11159"
	case upstream.has("11153"):
		code, message, matched = "tool_continuation_rejected", "WorkBuddy rejected the tool continuation shape", "11153"
	case upstream.contentBlocked:
		code, message, matched = "content_blocked", "WorkBuddy blocked the request under security policy", "11128"
		upstream.noRetry = true
	case upstream.channelCheckConfirmed || (upstream.envelopeText == "" && (channelCheckCodeRE.Match(body) || isChannelPhrase(string(body)))):
		code, message, matched = "channel_rejected", "WorkBuddy rejected the client prompt shape", "11128"
		upstream.noRetry = true
	case upstream.ambiguous11128:
		code, message, matched = "request_rejected", "WorkBuddy rejected the request", "11128"
		upstream.noRetry = true
	case upstream.has("6020") || upstream.has("6021") || upstream.has("6022") || (status == http.StatusTooManyRequests && strings.Contains(text, "queue.waiting.title")):
		code, message, status = "upstream_queue_waiting", "WorkBuddy capacity queue is waiting; retry later without cooling the account", http.StatusTooManyRequests
		switch {
		case upstream.has("6020"):
			matched = "6020"
		case upstream.has("6021"):
			matched = "6021"
		case upstream.has("6022"):
			matched = "6022"
		default:
			matched = "queue_waiting"
		}
	case upstream.has("11102"):
		code, message, status, matched = "model_not_found", "WorkBuddy account does not serve the requested model", http.StatusBadRequest, "11102"
	case upstream.has("11158"):
		code, message, status, matched = "model_account_blocked", "WorkBuddy blocked this model for the current account type", http.StatusForbidden, "11158"
	case upstream.has("11129"):
		code, message, status, matched = "tool_schema_invalid", "WorkBuddy rejected an invalid tool parameter schema", http.StatusBadRequest, "11129"
	case upstream.has("11133"):
		code, message, status, matched = "model_param_invalid", "WorkBuddy rejected invalid model request parameters", http.StatusBadRequest, "11133"
	case upstream.has("11134"):
		code, message, status, matched = "provider_overloaded", "WorkBuddy model provider is temporarily overloaded", http.StatusServiceUnavailable, "11134"
	case upstream.has("11135"):
		code, message, status, matched = "invalid_image_data", "WorkBuddy rejected invalid image input data", http.StatusBadRequest, "11135"
	case upstream.has("11148"):
		code, message, status, matched = "tool_sequence_mismatch", "WorkBuddy rejected mismatched tool call/result sequence", http.StatusBadRequest, "11148"
	case upstream.has("11150"):
		code, message, status, matched = "reasoning_effort_required", "WorkBuddy requires an explicit reasoning effort for this model", http.StatusBadRequest, "11150"
	case upstream.has("11151"):
		code, message, status, matched = "empty_content", "WorkBuddy rejected empty message content", http.StatusBadRequest, "11151"
	case upstream.has("context_length_exceeded") || upstream.has("context_window_exceeded") || strings.Contains(text, "maximum context length") || strings.Contains(text, "context window exceeded") || strings.Contains(text, "上下文超限"):
		code, message = "context_length_exceeded", "WorkBuddy rejected a request exceeding the model context limit"
	case upstream.has("6004"):
		// Model-scoped usage frequency limit. The body carries the exact reset
		// deadline, so CPA cools only this model until the account's usage
		// window reopens and the client learns the real retry time.
		code, message, matched = "transient_rate_limit", "WorkBuddy usage frequency limit exceeded", "6004"
		if deadline := upstream.resetDeadline(); retryAfterUntil(deadline, now) != "" {
			message += "; usage resets at " + deadline.UTC().Format(time.RFC3339)
		}
	case upstream.has("6023"):
		code, message, status, matched = "transient_rate_limit", "WorkBuddy token quota limit exceeded", http.StatusTooManyRequests, "6023"
	case upstream.has("14024"):
		code, message, status, matched = "transient_rate_limit", "WorkBuddy model pool usage limit exceeded", http.StatusTooManyRequests, "14024"
	case upstream.has("14003"):
		// Capacity saturation is model-scoped and carries no deadline; CPA's
		// default transient cooldown applies and other models stay selectable.
		code, message, matched = "transient_rate_limit", "WorkBuddy model capacity is saturated; retry later or switch models", "14003"
	case status == http.StatusForbidden:
		code, message = "model_permission_denied", "WorkBuddy denied access to this model"
	case status == http.StatusTooManyRequests:
		code, message = "rate_limit_exceeded", "WorkBuddy rate limit exceeded"
	case status == http.StatusRequestTimeout || status == http.StatusGatewayTimeout:
		code, message = "upstream_timeout", "WorkBuddy request timed out"
	case status >= 500:
		code, message = "upstream_unavailable", "WorkBuddy service is temporarily unavailable"
	}
	if matched == "" {
		for _, candidate := range upstream.codes {
			if _, err := strconv.ParseUint(candidate, 10, 32); err == nil && len(candidate) <= 9 {
				matched = candidate
				break
			}
		}
	}
	if matched != "" {
		message += " (upstream code " + matched + ")"
	}
	if len(bytes.TrimSpace(body)) == 0 {
		message += " (http " + strconv.Itoa(status) + ", empty body)"
	}
	var modelResetAt time.Time
	retryAfter, headerOverDay := parseRetryAfterHeader(headers)
	if (retryAfter == "" || headerOverDay) && upstream.retryAfter != "" {
		retryAfter = upstream.retryAfter
	}
	if code == "channel_rejected" || code == "content_blocked" || code == "request_rejected" {
		retryAfter = ""
	}
	if code == "account_restricted" && retryAfter == "" {
		retryAfter = "86400"
	}
	if status == http.StatusTooManyRequests {
		// A body resetAt deadline is more precise than any header hint.
		deadline := upstream.resetDeadline()
		if reset := retryAfterUntil(deadline, now); reset != "" {
			retryAfter = reset
			if !credentialScoped && code == "transient_rate_limit" {
				modelResetAt = deadline.UTC()
			}
		}
	}
	return &Error{
		Code:             code,
		Message:          message,
		HTTPStatus:       status,
		UpstreamCode:     matched,
		RetryAfter:       retryAfter,
		CredentialScoped: credentialScoped,
		NoRetry:          upstream.noRetry,
		modelResetAt:     modelResetAt,
	}
}

func parseRetryAfterHeader(headers map[string][]string) (val string, overDay bool) {
	if raw := safeRetryAfter(chatHeader(headers, "Retry-After")); raw != "" {
		if secs, err := strconv.ParseInt(raw, 10, 64); err == nil {
			return raw, secs > 86400
		}
		if when, err := http.ParseTime(raw); err == nil {
			return raw, time.Until(when) > 24*time.Hour
		}
		return raw, false
	}
	for _, name := range [...]string{"Retry-After-Ms", "X-Retry-After-Ms"} {
		raw := strings.TrimSpace(chatHeader(headers, name))
		if raw == "" || !safeValue(raw) {
			continue
		}
		if ms, err := strconv.ParseInt(raw, 10, 64); err == nil && ms > 0 {
			secs := (ms + 999) / 1000
			return strconv.FormatInt(secs, 10), secs > 86400
		}
	}
	return "", false
}

func safeRetryAfter(value string) string {
	value = strings.TrimSpace(value)
	if len(value) == 0 || len(value) > 128 || !safeValue(value) {
		return ""
	}
	if seconds, err := strconv.ParseUint(value, 10, 64); err == nil && seconds <= uint64((1<<63-1)/time.Second) {
		return value
	}
	if _, err := http.ParseTime(value); err == nil {
		return value
	}
	return ""
}
