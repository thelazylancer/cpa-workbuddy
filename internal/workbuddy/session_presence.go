// Adapted from desktop 5.13.x / 5.14.1 session lifecycle contracts documented in
// https://github.com/yreidev/workbuddy2api-panel/blob/main/internal/upstream/session_presence.go
package workbuddy

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode"
)

const (
	sessionReportPath    = "/v2/plugin/auth/sessions/report"
	sessionHeartbeatPath = "/v2/plugin/auth/sessions/heartbeat"
	sessionStatusPath    = "/v2/plugin/auth/sessions/status"

	sessionHeartbeatMinSeconds = 10
	sessionHeartbeatMaxSeconds = 3600
	sessionAxiosUserAgent      = "axios/1.16.1"
	sessionStatusProbeCooldown = 2 * time.Minute
	sessionTitleMaxRunes       = 120
	sessionContentMaxRunes     = 400
)

// SessionPresenceState tracks per-account desktop session presence and revocation probe results.
type SessionPresenceState struct {
	ReportedAt       *time.Time `json:"reported_at,omitempty"`
	LastHeartbeatAt  *time.Time `json:"last_heartbeat_at,omitempty"`
	NextHeartbeatAt  *time.Time `json:"next_heartbeat_at,omitempty"`
	LastHeartbeatErr string     `json:"last_heartbeat_err,omitempty"`
	StatusCheckedAt  *time.Time `json:"status_checked_at,omitempty"`
	Revoked          bool       `json:"revoked"`
	RevokedReason    string     `json:"revoked_reason,omitempty"`
	RevokedTitle     string     `json:"revoked_title,omitempty"`
	RevokedContent   string     `json:"revoked_content,omitempty"`
	RevokedAt        *time.Time `json:"revoked_at,omitempty"`
	HTTPStatus       int        `json:"http_status,omitempty"`
}

// SessionStatusResult is the read-only result of GET /v2/plugin/auth/sessions/status.
type SessionStatusResult struct {
	Revoked    bool       `json:"revoked"`
	Reason     string     `json:"reason,omitempty"`
	Title      string     `json:"title,omitempty"`
	Content    string     `json:"content,omitempty"`
	RevokedAt  *time.Time `json:"revoked_at,omitempty"`
	HTTPStatus int        `json:"http_status,omitempty"`
}

func (s *Service) wakeHeartbeat() {
	if s.hbWake == nil {
		return
	}
	s.mu.Lock()
	started := s.hbStarted
	s.mu.Unlock()
	if !started {
		return
	}
	select {
	case s.hbWake <- struct{}{}:
	default:
	}
}

func (s *Service) sessionPresenceSnapshot(authID string) *SessionPresenceState {
	if authID == "" {
		return nil
	}
	s.presenceMu.RLock()
	defer s.presenceMu.RUnlock()
	cur := s.sessionPresence[authID]
	if cur == nil {
		return nil
	}
	cp := *cur
	return &cp
}

func (s *Service) updateSessionPresence(authID string, fn func(st *SessionPresenceState)) {
	if authID == "" || fn == nil {
		return
	}
	s.presenceMu.Lock()
	defer s.presenceMu.Unlock()
	if s.sessionPresence == nil {
		s.sessionPresence = make(map[string]*SessionPresenceState)
	}
	cur := s.sessionPresence[authID]
	if cur == nil {
		cur = &SessionPresenceState{}
		s.sessionPresence[authID] = cur
	}
	fn(cur)
}

func (s *Service) buildSessionHeaders(chosen site, stored credential, withDeviceReport bool) map[string][]string {
	av := defaultAppVersionForSite(chosen.id)
	product := "WorkBuddy"
	if chosen.id == "workbuddy-ai" {
		product = "workbuddy-ai"
	}
	headers := map[string][]string{
		"Accept":            {"application/json, text/plain, */*"},
		"X-Request-ID":      {randomHexBytes(16)},
		"User-Agent":        {sessionAxiosUserAgent},
		"Authorization":     {"Bearer " + stored.AccessToken},
		"X-Domain":          {requestDomain(chosen, stored.Domain)},
		"X-Client-Version":  {av},
		"X-Client-Platform": {"macos"},
		"X-Client-Product":  {product},
	}
	if stored.EnterpriseID != "" {
		headers["X-Enterprise-Id"] = []string{stored.EnterpriseID}
		headers["X-Tenant-Id"] = []string{stored.EnterpriseID}
	}
	if tok := s.resolveDeviceTokenForSite(chosen.id, stored.UID); tok != "" {
		headers["X-Device-Token"] = []string{tok}
	}
	if withDeviceReport {
		devID := accountDeviceID(stored)
		prof := deviceProfileForSeed(devID)
		if devID != "" {
			headers["X-Device-Id"] = []string{devID}
			headers["X-Channel-Device-Id"] = []string{devID}
		}
		if name := encodeDeviceNameHeader(prof.DeviceName); name != "" {
			headers["X-Device-Name"] = []string{name}
		}
		if pv := prof.platformVersion(); pv != "" {
			headers["X-Client-Platform-Version"] = []string{pv}
		}
	}
	return headers
}

// doSessionRequest executes a session presence request directly via host.http.do
// without ever triggering token refresh, preventing keepalive loops from rotating RT.
func (s *Service) doSessionRequest(ctx context.Context, chosen site, stored credential, callbackID string, call func(string, []byte) ([]byte, error), method, path string, withDeviceReport bool) (int, []byte, error) {
	if ctx.Err() != nil {
		return 0, nil, failure("request_cancelled", "session presence request cancelled", 408)
	}
	if call == nil {
		return 0, nil, failure("host_unavailable", "host HTTP callback is unavailable", 503)
	}
	if strings.TrimSpace(stored.AccessToken) == "" {
		return 0, nil, failure("invalid_credentials", "empty access token", 400)
	}
	headers := s.buildSessionHeaders(chosen, stored, withDeviceReport)
	rawReq, err := json.Marshal(hostRequest{
		Method:         method,
		URL:            chosen.endpoint + path,
		Headers:        headers,
		HostCallbackID: callbackID,
	})
	if err != nil {
		return 0, nil, failure("internal_error", "cannot encode session request", 500)
	}
	reply, err := call("host.http.do", rawReq)
	if err != nil {
		return 0, nil, failure("host_http_failed", "host HTTP request failed", 502)
	}
	var envelope struct {
		OK     bool `json:"ok"`
		Result struct {
			StatusCode int
			Headers    map[string][]string
			Body       []byte
		} `json:"result"`
	}
	if json.Unmarshal(reply, &envelope) != nil || !envelope.OK || envelope.Result.StatusCode < 100 || envelope.Result.StatusCode > 599 {
		return 0, nil, failure("host_http_failed", "host returned an invalid HTTP response", 502)
	}
	body := envelope.Result.Body
	if len(body) > 1<<20 {
		body = body[:1<<20]
	}
	return envelope.Result.StatusCode, body, nil
}

func (s *Service) reportSession(ctx context.Context, authID string, chosen site, stored credential, callbackID string, call func(string, []byte) ([]byte, error)) error {
	status, raw, err := s.doSessionRequest(ctx, chosen, stored, callbackID, call, http.MethodPost, sessionReportPath, true)
	if err != nil {
		return err
	}
	if status >= 300 {
		return fmt.Errorf("sessions/report HTTP %d", status)
	}
	if _, err := parseOptionalSessionEnvelope(raw); err != nil {
		return err
	}
	now := time.Now().UTC()
	s.updateSessionPresence(authID, func(st *SessionPresenceState) {
		st.ReportedAt = &now
	})
	return nil
}

func (s *Service) heartbeatSession(ctx context.Context, authID string, chosen site, stored credential, callbackID string, call func(string, []byte) ([]byte, error)) (time.Duration, error) {
	status, raw, err := s.doSessionRequest(ctx, chosen, stored, callbackID, call, http.MethodPost, sessionHeartbeatPath, false)
	if err != nil {
		s.updateSessionPresence(authID, func(st *SessionPresenceState) {
			st.LastHeartbeatErr = sanitizeLogError(err.Error())
		})
		return 0, err
	}
	if status >= 300 {
		msg := fmt.Sprintf("sessions/heartbeat HTTP %d", status)
		s.updateSessionPresence(authID, func(st *SessionPresenceState) {
			st.LastHeartbeatErr = msg
			if status == http.StatusUnauthorized {
				st.RevokedReason = "unauthorized"
			}
		})
		return 0, fmt.Errorf("%s", msg)
	}
	payload, err := parseOptionalSessionEnvelope(raw)
	if err != nil {
		s.updateSessionPresence(authID, func(st *SessionPresenceState) {
			st.LastHeartbeatErr = sanitizeLogError(err.Error())
		})
		return 0, err
	}
	nextInterval := parseNextHeartbeatInterval(payload)
	now := time.Now().UTC()
	fallback := time.Duration(s.effectiveSessionHeartbeatMinutes()) * time.Minute
	sched := nextInterval
	if sched <= 0 {
		sched = fallback
	}
	nextAt := now.Add(sched)
	s.updateSessionPresence(authID, func(st *SessionPresenceState) {
		st.LastHeartbeatAt = &now
		st.NextHeartbeatAt = &nextAt
		st.LastHeartbeatErr = ""
		st.Revoked = false
		if st.RevokedReason == "unauthorized" {
			st.RevokedReason = ""
		}
	})
	return nextInterval, nil
}

func (s *Service) checkSessionStatus(ctx context.Context, authID string, chosen site, stored credential, callbackID string, call func(string, []byte) ([]byte, error)) (SessionStatusResult, error) {
	status, raw, err := s.doSessionRequest(ctx, chosen, stored, callbackID, call, http.MethodGet, sessionStatusPath, false)
	if err != nil {
		return SessionStatusResult{}, err
	}
	now := time.Now().UTC()
	if parsed, ok := parseSessionStatusPayload(raw); ok {
		parsed.HTTPStatus = status
		if parsed.Revoked || status < 300 {
			s.updateSessionPresence(authID, func(st *SessionPresenceState) {
				st.StatusCheckedAt = &now
				st.HTTPStatus = status
				st.Revoked = parsed.Revoked
				st.RevokedReason = parsed.Reason
				st.RevokedTitle = parsed.Title
				st.RevokedContent = parsed.Content
				st.RevokedAt = parsed.RevokedAt
			})
			return parsed, nil
		}
	}
	if status >= 300 {
		res := SessionStatusResult{HTTPStatus: status}
		if status == http.StatusUnauthorized {
			res.Reason = "unauthorized"
		}
		s.updateSessionPresence(authID, func(st *SessionPresenceState) {
			st.StatusCheckedAt = &now
			st.HTTPStatus = status
			if status == http.StatusUnauthorized {
				st.RevokedReason = "unauthorized"
			}
		})
		return res, fmt.Errorf("sessions/status HTTP %d", status)
	}
	res := SessionStatusResult{HTTPStatus: status, Reason: "active"}
	s.updateSessionPresence(authID, func(st *SessionPresenceState) {
		st.StatusCheckedAt = &now
		st.HTTPStatus = status
		st.Revoked = false
		st.RevokedReason = "active"
		st.RevokedTitle = ""
		st.RevokedContent = ""
		st.RevokedAt = nil
	})
	return res, nil
}

func parseOptionalSessionEnvelope(raw []byte) (json.RawMessage, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, nil
	}
	var env struct {
		Code *int            `json:"code"`
		Msg  string          `json:"msg"`
		Data json.RawMessage `json:"data"`
	}
	if json.Unmarshal(trimmed, &env) != nil {
		return nil, nil
	}
	if env.Code != nil && *env.Code != 0 {
		return nil, fmt.Errorf("session API code=%d msg=%s", *env.Code, sanitizeSessionText(env.Msg, 120))
	}
	d := bytes.TrimSpace(env.Data)
	if len(d) > 0 && !bytes.Equal(d, []byte("null")) {
		return env.Data, nil
	}
	return trimmed, nil
}

func parseNextHeartbeatInterval(payload []byte) time.Duration {
	if len(bytes.TrimSpace(payload)) == 0 {
		return 0
	}
	var body struct {
		NextSnake *float64 `json:"next_heartbeat_seconds"`
		NextCamel *float64 `json:"nextHeartbeatSeconds"`
	}
	if json.Unmarshal(payload, &body) != nil {
		return 0
	}
	var secs int
	switch {
	case body.NextSnake != nil:
		secs = int(*body.NextSnake)
	case body.NextCamel != nil:
		secs = int(*body.NextCamel)
	default:
		return 0
	}
	if secs <= 0 {
		return 0
	}
	if secs < sessionHeartbeatMinSeconds {
		secs = sessionHeartbeatMinSeconds
	}
	if secs > sessionHeartbeatMaxSeconds {
		secs = sessionHeartbeatMaxSeconds
	}
	return time.Duration(secs) * time.Second
}

func parseSessionStatusPayload(raw []byte) (SessionStatusResult, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return SessionStatusResult{}, false
	}
	var outer struct {
		Data json.RawMessage `json:"data"`
	}
	payload := trimmed
	if json.Unmarshal(trimmed, &outer) == nil && len(bytes.TrimSpace(outer.Data)) > 0 && bytes.TrimSpace(outer.Data)[0] == '{' {
		payload = outer.Data
	}
	var obj struct {
		Revoked        *bool  `json:"revoked"`
		Status         string `json:"status"`
		Reason         string `json:"reason"`
		Title          string `json:"title"`
		Content        string `json:"content"`
		Message        string `json:"message"`
		RevokedAtSnake string `json:"revoked_at"`
		RevokedAtCamel string `json:"revokedAt"`
	}
	if json.Unmarshal(payload, &obj) != nil {
		return SessionStatusResult{}, false
	}
	hasSignal := obj.Revoked != nil || obj.Reason != "" || obj.Status != "" || obj.Title != "" || obj.Content != ""
	if !hasSignal {
		return SessionStatusResult{}, false
	}
	res := SessionStatusResult{
		Reason:  sanitizeSessionText(firstNonEmptyStr(obj.Reason, obj.Status), 64),
		Title:   sanitizeSessionText(obj.Title, sessionTitleMaxRunes),
		Content: sanitizeSessionText(firstNonEmptyStr(obj.Content, obj.Message), sessionContentMaxRunes),
	}
	if obj.Revoked != nil {
		res.Revoked = *obj.Revoked
	} else if strings.EqualFold(res.Reason, "session_revoked") || strings.EqualFold(obj.Status, "revoked") {
		res.Revoked = true
	}
	if ts := firstNonEmptyStr(obj.RevokedAtSnake, obj.RevokedAtCamel); ts != "" {
		if t, ok := parseBeijingTime(ts); ok {
			u := t.UTC()
			res.RevokedAt = &u
		}
	}
	return res, true
}

func firstNonEmptyStr(vals ...string) string {
	for _, v := range vals {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}

func sanitizeSessionText(raw string, maxRunes int) string {
	var b strings.Builder
	count := 0
	for _, r := range strings.TrimSpace(raw) {
		if unicode.IsControl(r) {
			continue
		}
		if maxRunes > 0 && count >= maxRunes {
			break
		}
		b.WriteRune(r)
		count++
	}
	return b.String()
}

func (s *Service) effectiveSessionHeartbeatMinutes() int {
	m := s.Config().SessionHeartbeatMinutes
	if m < MinSessionHeartbeatMinutes || m > MaxSessionHeartbeatMinutes {
		return DefaultSessionHeartbeatMinutes
	}
	return m
}

func (s *Service) probeSessionStatusAsync(authID string, chosen site, stored credential, callbackID string, call func(string, []byte) ([]byte, error)) {
	if authID == "" || call == nil || !s.Config().SessionHeartbeatEnabled {
		return
	}
	now := time.Now()
	s.presenceMu.Lock()
	if s.statusProbeAt == nil {
		s.statusProbeAt = make(map[string]time.Time)
	}
	if last, ok := s.statusProbeAt[authID]; ok && now.Sub(last) < sessionStatusProbeCooldown {
		s.presenceMu.Unlock()
		return
	}
	s.statusProbeAt[authID] = now
	s.presenceMu.Unlock()

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.jobs.Add(1)
	execCtx := s.execCtx
	s.mu.Unlock()

	go func() {
		defer s.jobs.Done()
		defer func() {
			if r := recover(); r != nil {
				emitHostLog(call, callbackID, "error", "WorkBuddy session status probe panicked", map[string]any{"panic": fmt.Sprint(r)})
			}
		}()
		ctx, cancel := context.WithTimeout(execCtx, 10*time.Second)
		defer cancel()
		_, _ = s.checkSessionStatus(ctx, authID, chosen, stored, callbackID, call)
	}()
}

func (s *Service) schedulePostLoginPresence(auth AuthData, callbackID string, call func(string, []byte) ([]byte, error)) {
	if call == nil || !s.Config().SessionHeartbeatEnabled {
		return
	}
	stored, _, handled, err := credentialFromJSON(auth.StorageJSON)
	if err != nil || !handled {
		return
	}
	chosen, err := credentialSite(stored)
	if err != nil {
		return
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.jobs.Add(1)
	execCtx := s.execCtx
	s.mu.Unlock()

	go func() {
		defer s.jobs.Done()
		defer func() {
			if r := recover(); r != nil {
				emitHostLog(call, callbackID, "error", "WorkBuddy post-login session presence panicked", map[string]any{"panic": fmt.Sprint(r)})
			}
		}()
		delay := 500 * time.Millisecond
		if testing.Testing() {
			delay = 5 * time.Millisecond
		}
		if sleepCtx(execCtx, delay) != nil {
			return
		}
		ctx, cancel := context.WithTimeout(execCtx, 25*time.Second)
		defer cancel()
		_ = s.reportSession(ctx, auth.ID, chosen, stored, callbackID, call)
		_, _ = s.heartbeatSession(ctx, auth.ID, chosen, stored, callbackID, call)
	}()
}

func (s *Service) ensureHeartbeatLoop() {
	s.mu.Lock()
	if s.closed || s.hbStarted {
		s.mu.Unlock()
		return
	}
	s.hbStarted = true
	s.jobs.Add(1)
	s.mu.Unlock()

	go func() {
		defer s.jobs.Done()
		defer func() {
			if r := recover(); r != nil {
				emitHostLog(s.currentHostCall(), "", "error", "WorkBuddy session heartbeat loop panicked", map[string]any{"panic": fmt.Sprint(r)})
			}
		}()
		s.runHeartbeatLoop()
	}()
}

func (s *Service) runHeartbeatLoop() {
	// Wait before the first background pass so plugin registration/startup never
	// bursts host.auth.list calls synchronously during initialization.
	timer := time.NewTimer(1 * time.Minute)
	defer timer.Stop()
	select {
	case <-s.execCtx.Done():
		return
	case <-timer.C:
	}
	for s.execCtx.Err() == nil {
		cfg := s.Config()
		if !cfg.SessionHeartbeatEnabled {
			s.waitHeartbeat(0)
			continue
		}
		call := s.currentHostCall()
		if call != nil {
			s.runHeartbeatPass(call)
		}
		s.waitHeartbeat(5 * time.Minute)
	}
}

func (s *Service) waitHeartbeat(d time.Duration) {
	var timer *time.Timer
	var ch <-chan time.Time
	if d > 0 {
		timer = time.NewTimer(d)
		ch = timer.C
		defer timer.Stop()
	}
	select {
	case <-s.execCtx.Done():
	case <-s.hbWake:
	case <-ch:
	}
}

func (s *Service) runHeartbeatPass(call func(string, []byte) ([]byte, error)) {
	entries, err := hostAuthList(call)
	if err != nil {
		return
	}
	now := time.Now().UTC()
	var due []hostAuthEntry
	for _, entry := range entries {
		if entry.Disabled || entry.AuthIndex == "" {
			continue
		}
		if st := s.sessionPresenceSnapshot(entry.ID); st != nil && st.NextHeartbeatAt != nil && now.Before(*st.NextHeartbeatAt) {
			continue
		}
		due = append(due, entry)
	}
	if len(due) == 0 {
		return
	}
	sem := make(chan struct{}, 2)
	var wg sync.WaitGroup
	for i, entry := range due {
		if s.execCtx.Err() != nil {
			break
		}
		wg.Add(1)
		go func(idx int, e hostAuthEntry) {
			defer wg.Done()
			defer func() {
				if r := recover(); r != nil {
					emitHostLog(call, "", "error", "WorkBuddy heartbeat worker panicked", map[string]any{"panic": fmt.Sprint(r)})
				}
			}()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-s.execCtx.Done():
				return
			}
			if idx > 0 && !testing.Testing() {
				if sleepCtx(s.execCtx, time.Duration(idx%3+1)*400*time.Millisecond) != nil {
					return
				}
			}
			rec, gErr := hostAuthGet(call, e.AuthIndex)
			if gErr != nil || rec.Auth.Disabled {
				return
			}
			ctx, cancel := context.WithTimeout(s.execCtx, 25*time.Second)
			defer cancel()
			if st := s.sessionPresenceSnapshot(rec.Auth.ID); st == nil || st.ReportedAt == nil {
				_ = s.reportSession(ctx, rec.Auth.ID, rec.Site, rec.Stored, "", call)
			}
			_, _ = s.heartbeatSession(ctx, rec.Auth.ID, rec.Site, rec.Stored, "", call)
		}(i, entry)
	}
	wg.Wait()
}
