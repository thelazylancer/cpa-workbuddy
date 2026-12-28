package workbuddy

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	deviceTokenCacheTTL = 5 * time.Second
	maxDeviceTokenBytes = 131072
)

// validDeviceToken accepts single-line visible ASCII (0x21..0x7E) up to 128 KiB.
// Real 5.13.x TuringShieldSDK v3 tokens on Windows can reach 28-38 KiB.
func validDeviceToken(tok string) bool {
	if len(tok) == 0 || len(tok) > maxDeviceTokenBytes {
		return false
	}
	for i := 0; i < len(tok); i++ {
		if tok[i] < 0x21 || tok[i] > 0x7e {
			return false
		}
	}
	return true
}

type cachedDeviceToken struct {
	token    string
	loadedAt time.Time
}

type deviceTokenCache struct {
	mu      sync.Mutex
	path    string
	entries map[string]cachedDeviceToken
}

func (c *deviceTokenCache) clear() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.path = ""
	c.entries = nil
}

func readBoundedTokenFile(path string) (string, bool) {
	info, err := os.Stat(path)
	if err != nil || info.IsDir() || info.Size() <= 0 || info.Size() > maxDeviceTokenBytes {
		return "", false
	}
	f, err := os.Open(path)
	if err != nil {
		return "", false
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxDeviceTokenBytes+1))
	if err != nil || len(raw) > maxDeviceTokenBytes {
		return "", false
	}
	tok := strings.TrimSpace(string(raw))
	if !validDeviceToken(tok) {
		return "", false
	}
	return tok, true
}

func safeTokenUIDSegment(uid string) bool {
	if uid == "" || len(uid) > 128 {
		return false
	}
	if strings.ContainsAny(uid, `/\:*?"<>|`) || uid == "." || uid == ".." || strings.Contains(uid, "..") {
		return false
	}
	return true
}

// resolveDeviceToken delegates to CN site lookup.
func (s *Service) resolveDeviceToken(uid string) string {
	return s.resolveDeviceTokenForSite("workbuddy", uid)
}

// resolveDeviceTokenForSite checks DeviceTokenPath first (5s TTL, 128 KiB guard,
// no cross-UID fallback in directory mode) and falls back to static DeviceToken.
// International WorkBuddy AI receives tokens only when device_token_intl is true.
func (s *Service) resolveDeviceTokenForSite(siteID, uid string) string {
	cfg := s.Config()
	if siteID == "workbuddy-ai" && !cfg.DeviceTokenIntl {
		return ""
	}
	uid = strings.TrimSpace(uid)
	if path := strings.TrimSpace(cfg.DeviceTokenPath); path != "" {
		now := time.Now()
		cacheKey := uid
		c := &s.deviceTokenCache
		c.mu.Lock()
		if c.path != path {
			c.path = path
			c.entries = make(map[string]cachedDeviceToken)
		}
		if entry, ok := c.entries[cacheKey]; ok && now.Sub(entry.loadedAt) < deviceTokenCacheTTL {
			tok := entry.token
			c.mu.Unlock()
			if tok != "" {
				return tok
			}
			return strings.TrimSpace(cfg.DeviceToken)
		}
		c.mu.Unlock()

		var resolved string
		if info, err := os.Stat(path); err == nil {
			if info.IsDir() {
				if uid == "" {
					// Login initiation phase only: read default.txt / default.token.
					for _, name := range []string{"default.txt", "default.token"} {
						if tok, ok := readBoundedTokenFile(filepath.Join(path, name)); ok {
							resolved = tok
							break
						}
					}
				} else if safeTokenUIDSegment(uid) {
					// Directory mode: strictly look up this UID's file; never fall back to another UID.
					for _, name := range []string{uid + ".txt", uid + ".token", uid} {
						if tok, ok := readBoundedTokenFile(filepath.Join(path, name)); ok {
							resolved = tok
							break
						}
					}
				}
			} else if tok, ok := readBoundedTokenFile(path); ok {
				resolved = tok
			}
		}

		c.mu.Lock()
		if c.path == path {
			if c.entries == nil {
				c.entries = make(map[string]cachedDeviceToken)
			}
			c.entries[cacheKey] = cachedDeviceToken{token: resolved, loadedAt: now}
		}
		c.mu.Unlock()
		if resolved != "" {
			return resolved
		}
	}
	return strings.TrimSpace(cfg.DeviceToken)
}

func randomHexBytes(n int) string {
	buf := make([]byte, n)
	_, _ = rand.Read(buf)
	return hex.EncodeToString(buf)
}

func (s *Service) applyOutboundIdentity(chosen site, stored credential, headers map[string][]string, isMessages bool) {
	// Strip known async OAuth revocation / stale client markers.
	for _, h := range []string{"X-Parent-Request-ID", "Origin", "Referer", "X-Client-ID"} {
		delete(headers, h)
	}
	if convReqID := chatHeader(headers, "X-Conversation-Request-ID"); convReqID != "" && chatHeader(headers, "X-Root-Request-ID") == "" {
		headers["X-Root-Request-ID"] = []string{convReqID}
	}
	traceID := chatHeader(headers, "X-Trace-ID")
	if len(traceID) != 32 {
		traceID = randomHexBytes(16)
		headers["X-Trace-ID"] = []string{traceID}
	}
	spanID := chatHeader(headers, "X-B3-SpanId")
	if len(spanID) != 16 {
		spanID = randomHexBytes(8)
		headers["X-B3-SpanId"] = []string{spanID}
	}
	if chatHeader(headers, "traceparent") == "" {
		headers["traceparent"] = []string{"00-" + traceID + "-" + spanID + "-01"}
	}
	if chatHeader(headers, "b3") == "" {
		headers["b3"] = []string{traceID + "-" + spanID + "-1"}
	}
	if chatHeader(headers, "X-B3-TraceId") == "" {
		headers["X-B3-TraceId"] = []string{traceID}
	}
	if chatHeader(headers, "X-B3-Sampled") == "" {
		headers["X-B3-Sampled"] = []string{"1"}
	}
	// Official 5.13.2/5.13.4 desktop clients do not send headless SDK headers.
	delete(headers, "X-Auth-Method")
	delete(headers, "X-Userinfo")

	cfg := s.Config()
	if chosen.id == "workbuddy" && !isMessages && s.effectiveCNOutboundProfile() == CNOutboundProfileLinuxCLI {
		cliVer := linuxCLIVersion
		if v := strings.TrimSpace(cfg.ClientCLIVersion); v != "" {
			cliVer = v
		}
		headers["User-Agent"] = []string{"CLI/" + cliVer + " CodeBuddy/" + cliVer}
		headers["X-IDE-Type"] = []string{"CLI"}
		headers["X-IDE-Name"] = []string{"CLI"}
		headers["X-IDE-Version"] = []string{cliVer}
		headers["X-Client-Version"] = []string{cliVer}
		headers["X-Client-Platform"] = []string{"linux"}
		headers["X-Client-Product"] = []string{"CodeBuddy"}
		if stored.EnterpriseID != "" {
			headers["X-Private-Data"] = []string{"true"}
		} else {
			headers["X-Private-Data"] = []string{"false"}
		}
		headers["X-CodeBuddy-Request"] = []string{"1"}
		headers["X-Agent-Runtime"] = []string{"other"}
		headers["X-Agent-Core"] = []string{"agent-cli"}
		headers["X-Feature-Module"] = []string{"cli_local"}
		headers["X-Stainless-OS"] = []string{"Linux"}
		headers["X-Stainless-Arch"] = []string{"x64"}
		headers["X-Stainless-Package-Version"] = []string{stainlessPackageVersion}
		headers["X-Stainless-Runtime-Version"] = []string{"v24.21.0"}
		// Official CLI 2.192.0 integrates TuringShield; forward X-Device-Token
		// only when explicitly configured/resolved, otherwise omit cleanly.
		if tok := s.resolveDeviceTokenForSite(chosen.id, stored.UID); tok != "" {
			headers["X-Device-Token"] = []string{tok}
		} else {
			delete(headers, "X-Device-Token")
			delete(headers, "X-Device-Token-Error")
		}
		return
	}

	s.applyVersionOverrides(chosen, headers)
	av := defaultAppVersionForSite(chosen.id)
	if v := strings.TrimSpace(cfg.ClientAppVersion); v != "" {
		av = v
	}
	product := "WorkBuddy"
	if chosen.id == "workbuddy-ai" {
		product = "workbuddy-ai"
	}
	headers["X-Client-Version"] = []string{av}
	headers["X-Client-Platform"] = []string{"macos"}
	headers["X-Client-Product"] = []string{product}
	headers["X-Agent-Core"] = []string{"agent-cli"}
	headers["X-Feature-Module"] = []string{""}
	if chosen.id == "workbuddy-ai" || stored.EnterpriseID != "" {
		headers["X-Private-Data"] = []string{"true"}
	} else {
		headers["X-Private-Data"] = []string{"false"}
	}
	if chatHeader(headers, "baggage") == "" {
		convID := chatHeader(headers, "X-Conversation-ID")
		turnID := chatHeader(headers, "X-Conversation-Request-ID")
		promptReqID := randomHexBytes(16)
		sendMs := strconv.FormatInt(time.Now().UnixMilli(), 10)
		headers["baggage"] = []string{
			"buddyId=,buddyName=,workbuddy.prompt_request_id=" + promptReqID +
				",workbuddy.client_send_time=" + sendMs +
				",codebuddy.session_id=" + convID +
				",workbuddy.client_platform=pc,codebuddy.conversation_request_id=" + turnID,
		}
	}
	if tok := s.resolveDeviceTokenForSite(chosen.id, stored.UID); tok != "" {
		headers["X-Device-Token"] = []string{tok}
	}
}

func injectPromptCacheKey(body map[string]json.RawMessage, siteID, authID, conversationID string) {
	if body == nil {
		return
	}
	if existing := strings.TrimSpace(compatibilityString(body["prompt_cache_key"])); existing != "" {
		return
	}
	if conversationID == "" {
		return
	}
	sum := sha256.Sum256([]byte(siteID + "|" + authID + "|" + conversationID))
	key := "wb:" + hex.EncodeToString(sum[:12])
	if encoded, err := json.Marshal(key); err == nil {
		body["prompt_cache_key"] = encoded
	}
}

func normalizeEmptyStopField(body map[string]json.RawMessage) {
	raw, exists := body["stop"]
	if !exists {
		return
	}
	var text string
	if json.Unmarshal(raw, &text) == nil && text == "" {
		delete(body, "stop")
	}
}
