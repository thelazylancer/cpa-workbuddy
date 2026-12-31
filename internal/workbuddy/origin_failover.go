package workbuddy

import (
	"bytes"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"
)

const (
	originFailureWindow    = 60 * time.Second
	originFailureThreshold = 3
	originOpenBase         = 15 * time.Second
	originOpenMax          = 120 * time.Second
	intlChannelFallbackTTL = 10 * time.Minute
	modelNotFoundBaseTTL   = 2 * time.Minute
	modelNotFoundMaxTTL    = 10 * time.Minute
)

var cnChatOrigins = []string{
	"https://copilot.tencent.com",
	"https://www.workbuddy.cn",
	"https://wb.tencentbuddy.com",
}

type originCircuit struct {
	failures  []time.Time
	openUntil time.Time
	strikes   int
}

type originBreakerState struct {
	mu      sync.Mutex
	origins map[string]*originCircuit
}

func newOriginBreakerState() *originBreakerState {
	return &originBreakerState{origins: make(map[string]*originCircuit)}
}

func (o *originBreakerState) clear() {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.origins = make(map[string]*originCircuit)
}

func (s *Service) pickCNChatOrigin(excluded map[string]bool) string {
	now := time.Now()
	if s.originBreaker != nil {
		s.originBreaker.mu.Lock()
		defer s.originBreaker.mu.Unlock()
		for _, origin := range cnChatOrigins {
			if excluded[origin] {
				continue
			}
			c := s.originBreaker.origins[origin]
			if c == nil || !c.openUntil.After(now) {
				return origin
			}
		}
	}
	for _, origin := range cnChatOrigins {
		if !excluded[origin] {
			return origin
		}
	}
	return cnChatOrigins[0]
}

func (s *Service) recordOriginFailure(origin string) {
	if s == nil || s.originBreaker == nil || origin == "" {
		return
	}
	now := time.Now()
	cutoff := now.Add(-originFailureWindow)
	o := s.originBreaker
	o.mu.Lock()
	defer o.mu.Unlock()
	c := o.origins[origin]
	if c == nil {
		c = &originCircuit{}
		o.origins[origin] = c
	}
	kept := c.failures[:0]
	for _, ts := range c.failures {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	c.failures = append(kept, now)
	if len(c.failures) >= originFailureThreshold {
		c.failures = c.failures[:0]
		pause := originOpenBase << min(c.strikes, 3)
		if pause > originOpenMax {
			pause = originOpenMax
		}
		c.strikes++
		c.openUntil = now.Add(pause)
	}
}

func (s *Service) recordOriginSuccess(origin string) {
	if s == nil || s.originBreaker == nil || origin == "" {
		return
	}
	o := s.originBreaker
	o.mu.Lock()
	defer o.mu.Unlock()
	delete(o.origins, origin)
}

func isOriginFailoverStatus(status int) bool {
	return status == http.StatusRequestTimeout ||
		status == http.StatusBadGateway ||
		status == http.StatusServiceUnavailable ||
		status == http.StatusGatewayTimeout
}

func replaceURLOrigin(fullURL, newOrigin string) string {
	idx := strings.Index(fullURL, "://")
	if idx < 0 {
		return fullURL
	}
	rest := fullURL[idx+3:]
	slash := strings.IndexByte(rest, '/')
	if slash < 0 {
		return newOrigin
	}
	return newOrigin + rest[slash:]
}

func extractURLOrigin(fullURL string) string {
	idx := strings.Index(fullURL, "://")
	if idx < 0 {
		return ""
	}
	rest := fullURL[idx+3:]
	slash := strings.IndexByte(rest, '/')
	if slash < 0 {
		return fullURL
	}
	return fullURL[:idx+3+slash]
}

var channelCheckCodeRE = regexp.MustCompile(`(?i)(?:['"])code\\*['"]\s*:\s*\\*['"]?(?:11128|11-128)\\*['"]?(?:\D|$)`)

func hasChannelCheckCode(body []byte) bool {
	detail := readUpstreamFailure(body)
	if detail.has("11128") || detail.has("11-128") || detail.has("channel_check_rejected") {
		return true
	}
	return channelCheckCodeRE.Match(body)
}

func isConfirmedChannelCheck(status int, body []byte) bool {
	if status != http.StatusBadRequest {
		return false
	}
	detail := readUpstreamFailure(body)
	if detail.contentBlocked {
		return false
	}
	if detail.channelCheckConfirmed {
		return true
	}
	if !hasChannelCheckCode(body) {
		return false
	}
	// Non-JSON legacy fallback only when envelope parsing produced no text.
	if detail.envelopeText != "" {
		return false
	}
	raw := string(body)
	lower := strings.ToLower(raw)
	return strings.Contains(raw, "渠道校验") ||
		strings.Contains(raw, "渠道校驗") ||
		strings.Contains(lower, "channel verification") ||
		strings.Contains(lower, "official client") ||
		strings.Contains(lower, "unapproved channel") ||
		strings.Contains(lower, "illegal api invocation")
}

func isGzipFallbackTrigger(status int, body []byte) bool {
	if status == http.StatusUnsupportedMediaType {
		return true
	}
	if status != http.StatusBadRequest {
		return false
	}
	lower := strings.ToLower(string(bytes.TrimSpace(body)))
	return strings.Contains(lower, "unmarshal chat params failed") ||
		strings.Contains(lower, "invalid character") ||
		strings.Contains(lower, "gzip") ||
		strings.Contains(lower, "content-encoding")
}

func (s *Service) shouldUseIntlConsole(authID string) bool {
	if s == nil || authID == "" {
		return false
	}
	now := time.Now()
	s.cooldownMu.Lock()
	defer s.cooldownMu.Unlock()
	until, ok := s.channelFallbackUntil[authID]
	if !ok {
		return false
	}
	if !until.After(now) {
		delete(s.channelFallbackUntil, authID)
		return false
	}
	return true
}

func (s *Service) noteIntlConsoleFallback(authID string) {
	if s == nil || authID == "" {
		return
	}
	s.cooldownMu.Lock()
	defer s.cooldownMu.Unlock()
	if s.channelFallbackUntil == nil {
		s.channelFallbackUntil = make(map[string]time.Time)
	}
	s.channelFallbackUntil[authID] = time.Now().Add(intlChannelFallbackTTL)
}
