package workbuddy

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"maps"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

// ExecutorResponse follows CPA's non-streaming executor response schema.
type ExecutorResponse struct {
	Payload  []byte
	Headers  map[string][]string
	Metadata map[string]any
}

type executorStreamResponse struct {
	Headers map[string][]string `json:"headers"`
}

type streamReference struct {
	StreamID string `json:"stream_id"`
	Error    string `json:"error,omitempty"`
}

type chatLease struct {
	call       func(string, []byte) ([]byte, error)
	upstream   string
	downstream string
	callbackID string
	upOnce     sync.Once
	upErr      error
	downOnce   sync.Once
	downErr    error
}

func hostRPC(call func(string, []byte) ([]byte, error), method string, req, target any) error {
	if call == nil {
		return failure("host_unavailable", "host callback is unavailable", 503)
	}
	raw, err := json.Marshal(req)
	if err != nil {
		return failure("internal_error", "cannot encode host callback request", 500)
	}
	reply, err := call(method, raw)
	if err != nil {
		return failure("host_callback_failed", "host callback failed", 502)
	}
	var envelope struct {
		OK     bool            `json:"ok"`
		Result json.RawMessage `json:"result"`
	}
	if json.Unmarshal(reply, &envelope) != nil || !envelope.OK || (target != nil && json.Unmarshal(envelope.Result, target) != nil) {
		return failure("host_callback_failed", "host returned an invalid callback response", 502)
	}
	return nil
}

func (lease *chatLease) closeUpstream() error {
	lease.upOnce.Do(func() {
		lease.upErr = hostRPC(lease.call, "host.http.stream_close", streamReference{StreamID: lease.upstream}, nil)
	})
	return lease.upErr
}

func (lease *chatLease) closeDownstream(err error) error {
	if lease.downstream == "" {
		return nil
	}
	lease.downOnce.Do(func() {
		ref := streamReference{StreamID: lease.downstream}
		if err != nil {
			ref.Error = err.Error()
		}
		lease.downErr = hostRPC(lease.call, "host.stream.close", ref, nil)
	})
	return lease.downErr
}

func (lease *chatLease) reportCleanup(stage string, cleanupErr error) {
	request := struct {
		HostCallbackID string            `json:"host_callback_id"`
		Level          string            `json:"level"`
		Message        string            `json:"message"`
		Fields         map[string]string `json:"fields"`
	}{lease.callbackID, "error", "WorkBuddy stream cleanup failed", map[string]string{"stage": stage, "error": cleanupErr.Error()}}
	if err := hostRPC(lease.call, "host.log", request, nil); err != nil {
		// The host diagnostic channel failed too; stderr is the last available sink.
		log.Print("WorkBuddy stream diagnostic callback failed: ", err, "; cleanup: ", cleanupErr)
	}
}

func (lease *chatLease) read(ctx context.Context) ([]byte, bool, error) {
	if ctx.Err() != nil {
		return nil, true, failure("request_cancelled", "WorkBuddy request was cancelled or expired", 408)
	}
	var chunk struct {
		Payload []byte `json:"payload"`
		Error   string `json:"error"`
		Done    bool   `json:"done"`
	}
	if err := hostRPC(lease.call, "host.http.stream_read", streamReference{StreamID: lease.upstream}, &chunk); err != nil {
		return nil, true, err
	}
	if ctx.Err() != nil {
		return nil, true, failure("request_cancelled", "WorkBuddy request was cancelled or expired", 408)
	}
	if chunk.Error != "" {
		return nil, true, failure("upstream_stream_failed", "WorkBuddy response stream failed", 502)
	}
	return chunk.Payload, chunk.Done, nil
}

func (s *Service) execute(ctx context.Context, method string, raw []byte, call func(string, []byte) ([]byte, error)) (any, error) {
	if method == "executor.identifier" {
		var req struct{}
		if err := decode(raw, &req); err != nil {
			return nil, err
		}
		return map[string]string{"identifier": provider}, nil
	}
	if method == "executor.count_tokens" || method == "executor.http_request" {
		return nil, failure("unsupported_operation", "WorkBuddy does not provide token counting or arbitrary HTTP forwarding", 501)
	}
	var req executorRequest
	if err := decode(raw, &req); err != nil {
		return nil, err
	}
	streaming := method == "executor.execute_stream"
	if streaming && req.StreamID == "" {
		return nil, failure("invalid_request", "streaming execution requires a host stream ID", 400)
	}
	titleMode := s.effectiveTitleMode()
	var titlePayload map[string]json.RawMessage
	isTitle := false
	if titleMode != TitleInterceptOff {
		isTitle, titlePayload = isTitleGenerationPayload(req.Payload)
		if isTitle && titleMode == TitleInterceptLocal {
			return respondSynthesizedTitle(req, streaming, call, synthesizeTitleText(titlePayload))
		}
	}
	if breakerErr := s.checkChannelBreaker(req.AuthID); breakerErr != nil {
		if isTitle && titleMode == TitleInterceptFallback && shouldFallbackTitleError(breakerErr) {
			return respondSynthesizedTitle(req, streaming, call, synthesizeTitleText(titlePayload))
		}
		return nil, breakerErr
	}
	reqSiteID, reqRestrictionSig := s.restrictionKeyForRequest(req)
	if waveErr := s.checkRestrictionGuards(reqSiteID, reqRestrictionSig); waveErr != nil {
		if isTitle && titleMode == TitleInterceptFallback && shouldFallbackTitleError(waveErr) {
			return respondSynthesizedTitle(req, streaming, call, synthesizeTitleText(titlePayload))
		}
		return nil, waveErr
	}
	if deadErr := s.sessionDead.check(reqSiteID, time.Now()); deadErr != nil {
		if isTitle && titleMode == TitleInterceptFallback && shouldFallbackTitleError(deadErr) {
			return respondSynthesizedTitle(req, streaming, call, synthesizeTitleText(titlePayload))
		}
		return nil, deadErr
	}
	if candidates, primaryModel, ok := s.fallbackCandidates(req); ok {
		resp, err := s.executeWithFallback(ctx, req, streaming, call, candidates, primaryModel)
		if err != nil && isTitle && titleMode == TitleInterceptFallback && shouldFallbackTitleError(err) {
			return respondSynthesizedTitle(req, streaming, call, synthesizeTitleText(titlePayload))
		}
		return resp, err
	}
	prepared, err := s.prepareChat(req, call)
	if err != nil {
		return nil, err
	}
	ctx, rawFinish, err := s.begin(ctx, 1200*time.Second)
	if err != nil {
		return nil, err
	}
	finish := sync.OnceFunc(rawFinish)
	if err := s.enforceCreditGuard(ctx, req, call, prepared); err != nil {
		finish()
		if isTitle && titleMode == TitleInterceptFallback && shouldFallbackTitleError(err) {
			return respondSynthesizedTitle(req, streaming, call, synthesizeTitleText(titlePayload))
		}
		return nil, err
	}
	resp, execErr, _ := s.runPreparedChat(ctx, req, streaming, call, prepared, finish, false, false)
	if execErr != nil {
		finish()
		if isTitle && titleMode == TitleInterceptFallback && shouldFallbackTitleError(execErr) {
			return respondSynthesizedTitle(req, streaming, call, synthesizeTitleText(titlePayload))
		}
		return nil, execErr
	}
	return resp, nil
}

func (s *Service) effectiveFirstEventTimeout(allowAdvance bool) time.Duration {
	if sec := s.Config().FirstEventTimeoutSeconds; sec > 0 {
		return time.Duration(sec) * time.Second
	}
	if allowAdvance {
		return DefaultFallbackFirstEventTimeout
	}
	return 0
}

const largePayloadResetThreshold = 2 << 20

func isEdgeResetTransportErr(err error) bool {
	if err == nil {
		return false
	}
	low := strings.ToLower(err.Error())
	return strings.Contains(low, "connection reset") ||
		strings.Contains(low, "broken pipe") ||
		strings.Contains(low, "econnreset") ||
		strings.Contains(low, "epipe") ||
		strings.Contains(low, "unexpected eof") ||
		strings.TrimSpace(low) == "eof" ||
		strings.HasSuffix(low, ": eof")
}

func (s *Service) probeHiddenAuthOnLargeReset(ctx context.Context, req executorRequest, call func(string, []byte) ([]byte, error)) *Error {
	if call == nil || len(req.StorageJSON) == 0 {
		return nil
	}
	auth, err := checkedAuth(req.AuthID, req.AuthProvider, req.StorageJSON, req.Metadata)
	if err != nil {
		return nil
	}
	stored, _, handled, err := credentialFromJSON(auth.StorageJSON)
	if err != nil || !handled {
		return nil
	}
	chosen, err := credentialSite(stored)
	if err != nil {
		return nil
	}
	probeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	rec := hostAuthRecord{Auth: auth, Stored: stored, Site: chosen}
	_, probeErr := callWorkBuddyAPI(probeCtx, rec, req.HostCallbackID, call, http.MethodGet, resourceSummaryPath, nil, nil)
	if probeErr != nil && isAPIUnauthorized(probeErr) {
		return failure("authentication_error", "WorkBuddy rejected credentials during large-payload reset probe", http.StatusUnauthorized)
	}
	return nil
}

func (s *Service) runPreparedChat(ctx context.Context, req executorRequest, streaming bool, call func(string, []byte) ([]byte, error), prepared preparedChat, finish func(), allowAdvance, hasRemainingFree bool) (any, error, bool) {
	signatureCorrected := false
	badImageRetries := 0
	queueRetried := false
	consoleRetried := false
	triedOrigins := make(map[string]bool)
	reqSiteID, reqRestrictionSig := s.restrictionKeyForRequest(req)
	const maxBadImageRetries = 3
	const maxChatAttempts = 8
	firstEventTimeout := s.effectiveFirstEventTimeout(allowAdvance)
	resumeEnabled := s.Config().StreamResumeEnabled && streaming && !prepared.messages && prepared.translation == nil && catalogModelIsFree(prepared.catalog)

	for range maxChatAttempts {
		attemptStartedAt := time.Now()
		curOrigin := extractURLOrigin(prepared.request.URL)
		if curOrigin != "" {
			triedOrigins[curOrigin] = true
		}
		var opened struct {
			StatusCode int                 `json:"status_code"`
			Headers    map[string][]string `json:"headers"`
			StreamID   string              `json:"stream_id"`
		}
		if err := hostRPC(call, "host.http.do_stream", prepared.request, &opened); err != nil {
			if len(prepared.request.Body) > largePayloadResetThreshold && isEdgeResetTransportErr(err) {
				if authErr := s.probeHiddenAuthOnLargeReset(ctx, req, call); authErr != nil {
					err = authErr
				}
			}
			s.usage.record(UsageEvent{
				AuthIndex: req.AuthID,
				Site:      reqSiteID,
				Model:     prepared.upstreamModel,
				Streaming: streaming,
				Status:    "error",
				Error:     "upstream transport error: " + sanitizeLogError(err.Error()),
			})
			var wbErr *Error
			if allowAdvance && errors.As(err, &wbErr) && shouldAdvanceFallback(wbErr, hasRemainingFree) {
				return nil, err, true
			}
			return nil, err, false
		}
		if opened.StreamID == "" {
			return nil, failure("host_callback_failed", "host returned no upstream stream ID", 502), false
		}
		lease := &chatLease{call: call, upstream: opened.StreamID, callbackID: req.HostCallbackID}
		if streaming {
			lease.downstream = req.StreamID
		}
		cancelled := make(chan struct{})
		stopCancel := context.AfterFunc(ctx, func() {
			defer close(cancelled)
			cancelErr := failure("request_cancelled", "WorkBuddy request was cancelled or expired", 408)
			if err := lease.closeUpstream(); err != nil {
				lease.reportCleanup("upstream", err)
			}
			if err := lease.closeDownstream(cancelErr); err != nil {
				lease.reportCleanup("downstream", err)
			}
		})
		var cleanupOnce sync.Once
		var cleanupErr error
		cleanup := func() error {
			cleanupOnce.Do(func() {
				cleanupErr = lease.closeUpstream()
				if !stopCancel() {
					<-cancelled
				}
			})
			return cleanupErr
		}
		if opened.StatusCode < 200 || opened.StatusCode >= 300 {
			// Error contents stay bounded and private, including the first 401.
			var body []byte
			var readErr error
			for len(body) < chatErrorLimit {
				chunk, done, err := lease.read(ctx)
				if err != nil {
					readErr = err
					break
				}
				remaining := chatErrorLimit - len(body)
				if len(chunk) > remaining {
					chunk = chunk[:remaining]
				}
				body = append(body, chunk...)
				if done {
					break
				}
			}
			closeErr := cleanup()
			if readErr != nil {
				httpErr := chatHTTPFailure(opened.StatusCode, opened.Headers, body)
				s.handleTerminalUpstreamErrorWithSig(req, reqSiteID, reqRestrictionSig, httpErr, call)
				if allowAdvance && shouldAdvanceFallback(httpErr, hasRemainingFree) {
					return nil, errors.Join(httpErr, readErr, closeErr), true
				}
				return nil, errors.Join(s.noteModelCooldown(req.AuthID, req.Model, httpErr), readErr, closeErr), false
			}
			if closeErr != nil {
				lease.reportCleanup("upstream", closeErr)
			}
			httpErr := chatHTTPFailure(opened.StatusCode, opened.Headers, body)
			if httpErr.UpstreamCode == "12153" {
				if opened, pause := s.sessionDead.recordHit(reqSiteID, req.AuthID, time.Now()); opened {
					emitHostLog(call, req.HostCallbackID, "warn", "WorkBuddy 12153 session-dead breaker opened", map[string]any{
						"site":    reqSiteID,
						"pause_s": int(pause / time.Second),
					})
				}
			}
			stopsReplay := httpErr.NoRetry || httpErr.RetryAfter != "" || httpErr.CredentialScoped ||
				opened.StatusCode == http.StatusUnauthorized || opened.StatusCode == http.StatusPaymentRequired ||
				opened.StatusCode == http.StatusForbidden || opened.StatusCode == http.StatusTooManyRequests ||
				httpErr.UpstreamCode == "6020" || httpErr.UpstreamCode == "11140" ||
				httpErr.UpstreamCode == "11158" || httpErr.UpstreamCode == "14003"
			// Gzip plain-body fallback when upstream cannot parse compressed payload.
			if !stopsReplay && !prepared.messages && !prepared.disableGzip && isGzipFallbackTrigger(opened.StatusCode, body) {
				prepared.disableGzip = true
				if err := prepared.encodeBody(); err != nil {
					return nil, errors.Join(err, closeErr), false
				}
				continue
			}
			// CN multi-origin failover on transient gateway statuses (408/502/503/504).
			if !stopsReplay && !prepared.messages && reqSiteID == "workbuddy" && s.Config().CNBackupOriginEnabled && isOriginFailoverStatus(opened.StatusCode) {
				s.recordOriginFailure(curOrigin)
				if nextOrigin := s.pickCNChatOrigin(triedOrigins); nextOrigin != "" && !triedOrigins[nextOrigin] {
					prepared.request.URL = replaceURLOrigin(prepared.request.URL, nextOrigin)
					continue
				}
			}
			if prepared.messages && !signatureCorrected && messagesSignatureRejected(body) {
				rewritten, changed, err := dropMessagesThinking(prepared.request.Body, true)
				if err != nil {
					return nil, errors.Join(err, closeErr), false
				}
				if changed {
					prepared.request.Body = rewritten
					var nextBody map[string]json.RawMessage
					if json.Unmarshal(rewritten, &nextBody) == nil {
						prepared.body = nextBody
					}
					signatureCorrected = true
					continue
				}
			}
			// Strip a single bad image block (unsupported_image_format) and retry the same
			// account without penalizing it or rotating away.
			if badImageRetries < maxBadImageRetries && opened.StatusCode == http.StatusBadRequest && prepared.body != nil && isBadImageFormat(body) {
				if fixedMsgs, ok := stripBadImageFromMessages(prepared.body["messages"], string(body)); ok {
					badImageRetries++
					prepared.body["messages"] = json.RawMessage(fixedMsgs)
					if err := prepared.encodeBody(); err != nil {
						return nil, errors.Join(err, closeErr), false
					}
					emitHostLog(call, req.HostCallbackID, "warn", "WorkBuddy stripped bad image part and retrying", map[string]any{
						"model":   prepared.upstreamModel,
						"attempt": badImageRetries,
					})
					delay := 200 * time.Millisecond
					if testing.Testing() {
						delay = 10 * time.Millisecond
					}
					if err := sleepCtx(ctx, delay); err != nil {
						return nil, errors.Join(failure("request_cancelled", "WorkBuddy request was cancelled or expired", 408), closeErr), false
					}
					continue
				}
			}
			refused, afterTools := chatCorrectionSignals(opened.StatusCode, body)
			changed, err := prepared.correct(refused, afterTools)
			if err != nil {
				return nil, errors.Join(err, closeErr), false
			}
			if changed {
				if err := prepared.encodeBody(); err != nil {
					return nil, errors.Join(err, closeErr), false
				}
				continue
			}
			// Intl /console/chat/completions fallback on confirmed 11128 channel check.
			if (!httpErr.NoRetry || httpErr.Code == "channel_rejected") && httpErr.RetryAfter == "" && !prepared.messages && !consoleRetried && reqSiteID == "workbuddy-ai" &&
				isConfirmedChannelCheck(opened.StatusCode, body) &&
				strings.Contains(prepared.request.URL, "/v2/chat/completions") {
				consoleRetried = true
				s.noteIntlConsoleFallback(req.AuthID)
				prepared.request.URL = strings.Replace(prepared.request.URL, "/v2/chat/completions", "/console/chat/completions", 1)
				continue
			}
			// Single short retry for capacity queue waiting in non-fallback mode.
			if !httpErr.NoRetry && httpErr.RetryAfter == "" && !allowAdvance && !queueRetried && httpErr.Code == "upstream_queue_waiting" && (httpErr.UpstreamCode == "6020" || httpErr.UpstreamCode == "queue_waiting") {
				queueRetried = true
				delay := 1 * time.Second
				if testing.Testing() {
					delay = 10 * time.Millisecond
				}
				if sleepCtx(ctx, delay) == nil {
					continue
				}
			}
			s.handleTerminalUpstreamErrorWithSig(req, reqSiteID, reqRestrictionSig, httpErr, call)
			if allowAdvance && shouldAdvanceFallback(httpErr, hasRemainingFree) {
				return nil, errors.Join(httpErr, closeErr), true
			}
			return nil, errors.Join(s.noteModelCooldown(req.AuthID, req.Model, httpErr), closeErr), false
		}
		if curOrigin != "" && reqSiteID == "workbuddy" {
			s.recordOriginSuccess(curOrigin)
		}
		s.sessionDead.recordSuccessAt(reqSiteID, attemptStartedAt)
		if ctx.Err() != nil {
			closeErr := cleanup()
			return nil, errors.Join(failure("request_cancelled", "WorkBuddy request was cancelled or expired", 408), closeErr), false
		}

		read := func() ([]byte, bool, error) { return lease.read(ctx) }
		if firstEventTimeout > 0 {
			replayRead, preErr := prebufferFirstEvent(ctx, lease, firstEventTimeout, prepared.messages, opened.Headers)
			if preErr != nil {
				closeErr := cleanup()
				if closeErr != nil {
					lease.reportCleanup("upstream", closeErr)
				}
				s.handleTerminalUpstreamErrorWithSig(req, reqSiteID, reqRestrictionSig, preErr, call)
				if allowAdvance && shouldAdvanceFallback(preErr, hasRemainingFree) {
					return nil, errors.Join(preErr, closeErr), true
				}
				return nil, errors.Join(s.noteModelCooldown(req.AuthID, req.Model, preErr), closeErr), false
			}
			read = replayRead
		}

		s.compatibility.remember(prepared.key, prepared.strategy)
		s.recordUpstreamSuccess(req.AuthID, prepared.upstreamModel)

		var resumeBody map[string]json.RawMessage
		baseHostReq := prepared.request
		if resumeEnabled && prepared.body != nil {
			resumeBody = make(map[string]json.RawMessage, len(prepared.body))
			maps.Copy(resumeBody, prepared.body)
		}
		prepared.body = nil
		prepared.request.Body = nil
		startedAt := time.Now()
		siteID := prepared.key.site
		if siteID == "" {
			siteID = "workbuddy"
		}
		factor := s.lookupModelCreditFactor(siteID, prepared.upstreamModel)
		if factor <= 0 && prepared.catalog != nil && prepared.catalog.CreditRate != nil && *prepared.catalog.CreditRate > 0 {
			factor = *prepared.catalog.CreditRate
		}
		if !streaming {
			payload, parseErr := prepared.consume(read, nil)
			closeErr := cleanup()
			finish()
			status := "success"
			var errText string
			if parseErr != nil || closeErr != nil {
				status = "error"
				errText = errors.Join(parseErr, closeErr).Error()
			}
			tokUsage, _ := extractTokenUsageFromPayload(payload)
			estCredits := 0.0
			if status == "success" {
				if tokUsage.UpstreamCredit > 0 {
					estCredits = tokUsage.UpstreamCredit
				} else {
					estCredits = factor
				}
				if estCredits > 0 {
					s.deductCachedCredits(req.AuthID, estCredits)
				}
			}
			s.usage.record(UsageEvent{
				AuthIndex:        req.AuthID,
				Site:             siteID,
				Model:            prepared.upstreamModel,
				Streaming:        false,
				Status:           status,
				DurationMs:       time.Since(startedAt).Milliseconds(),
				Usage:            tokUsage,
				CreditFactor:     factor,
				EstimatedCredits: estCredits,
				Error:            errText,
			})
			if parseErr != nil || closeErr != nil {
				return nil, errors.Join(parseErr, closeErr), false
			}
			return ExecutorResponse{Payload: payload, Headers: map[string][]string{"Content-Type": {"application/json"}}}, nil, false
		}
		downstreamID := req.StreamID
		go func() {
			defer finish()
			defer func() {
				if r := recover(); r != nil {
					panicErr := failure("internal_error", "WorkBuddy stream handler panicked", 500)
					_ = lease.closeDownstream(panicErr)
					_ = cleanup()
					lease.reportCleanup("stream_panic", panicErr)
				}
			}()
			var streamUsage TokenUsage
			var tracker *streamResumeTracker
			if resumeEnabled && len(resumeBody) > 0 {
				tracker = &streamResumeTracker{}
			}
			emitFrame := func(payload []byte) error {
				if ctx.Err() != nil {
					return failure("request_cancelled", "WorkBuddy request was cancelled or expired", 408)
				}
				if tracker != nil {
					tracker.observeFrame(payload)
				}
				if u, ok := extractTokenUsageFromPayload(payload); ok {
					streamUsage = mergeTokenUsage(streamUsage, u)
				}
				return hostRPC(call, "host.stream.emit", struct {
					StreamID string `json:"stream_id"`
					Payload  []byte `json:"payload"`
				}{downstreamID, payload}, nil)
			}
			_, streamErr := prepared.consume(read, emitFrame)
			if streamErr != nil && ctx.Err() == nil && tracker != nil && tracker.canResume() {
				if detail, ok := errors.AsType[*Error](streamErr); ok && detail.Code == "upstream_stream_incomplete" {
					if closeErr := cleanup(); closeErr != nil {
						lease.reportCleanup("upstream", closeErr)
					}
					streamErr = attemptChatStreamResume(ctx, call, baseHostReq, resumeBody, prepared.model, prepared.toolNames, tracker, emitFrame)
				}
			}
			status := "success"
			var errText string
			estCredits := factor
			if streamUsage.UpstreamCredit > 0 {
				estCredits = streamUsage.UpstreamCredit
			}
			if streamErr != nil {
				status = "error"
				errText = streamErr.Error()
				estCredits = 0
			} else if estCredits > 0 {
				s.deductCachedCredits(req.AuthID, estCredits)
			}
			s.usage.record(UsageEvent{
				AuthIndex:        req.AuthID,
				Site:             siteID,
				Model:            prepared.upstreamModel,
				Streaming:        true,
				Status:           status,
				DurationMs:       time.Since(startedAt).Milliseconds(),
				Usage:            streamUsage,
				CreditFactor:     factor,
				EstimatedCredits: estCredits,
				Error:            errText,
			})
			if closeErr := lease.closeDownstream(streamErr); closeErr != nil {
				lease.reportCleanup("downstream", closeErr)
			}
			if closeErr := cleanup(); closeErr != nil {
				lease.reportCleanup("upstream", closeErr)
			}
		}()
		return executorStreamResponse{Headers: map[string][]string{"Content-Type": {"text/event-stream"}}}, nil, false
	}
	return nil, failure("recovery_limit_exceeded", "WorkBuddy request exhausted its bounded recovery attempts", 502), false
}

func (s *Service) handleTerminalUpstreamError(req executorRequest, httpErr *Error, call func(string, []byte) ([]byte, error)) {
	siteID, reqSig := s.restrictionKeyForRequest(req)
	s.handleTerminalUpstreamErrorWithSig(req, siteID, reqSig, httpErr, call)
}

func (s *Service) handleTerminalUpstreamErrorWithSig(req executorRequest, siteID, reqSig string, httpErr *Error, call func(string, []byte) ([]byte, error)) {
	if httpErr == nil {
		return
	}
	if httpErr.Code == "account_restricted" || httpErr.UpstreamCode == "11140" {
		s.noteAccountRestricted(siteID, req.AuthID, reqSig, call, req.HostCallbackID)
	}
	if httpErr.UpstreamCode == "14018" || httpErr.Code == "credit_package_exhausted" {
		s.markCachedCreditsExhausted(req.AuthID)
	}
	if httpErr.Code == "channel_rejected" {
		s.noteChannelRejection(req.AuthID, call, req.HostCallbackID)
	}
	if httpErr.Code == "model_permission_denied" && httpErr.HTTPStatus == http.StatusForbidden {
		s.maybeSchedulePassiveCatalogRefresh(req.AuthID, req.HostCallbackID)
	}
}
