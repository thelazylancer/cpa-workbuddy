package workbuddy

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"math"
	"math/big"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	checkinStatusPath        = "/v2/billing/meter/checkin-activity-status"
	dailyCheckinPath         = "/v2/billing/meter/daily-checkin"
	intlCheckinStatusAltPath = "/billing/meter/checkin-activity-status"
	intlDailyCheckinAltPath  = "/billing/meter/daily-checkin"
	resourceSummaryPath      = "/billing/meter/get-user-resource-summary"
	resourcePaidPackagesPath = "/billing/meter/get-user-resource-paid-packages"
	resourceFreePackagesPath = "/billing/meter/get-user-resource-free-packages"
	enterpriseUsagePath      = "/v2/billing/meter/get-enterprise-user-usage"
)

var (
	paidPackageCodes = []string{
		"TCACA_code_002_AkiJS3ZHF5",
		"TCACA_code_005_maRGyrHhw1",
		"TCACA_code_003_FAnt7lcmRT",
		"TCACA_code_023_4xbGhMrE6q",
		"TCACA_code_026_BaESVICNoi",
		"TCACA_code_027_0FCGVA6vSa",
		"TCACA_code_043_6oIkxT7Z0S",
		"TCACA_code_009_0XmEQc2xOf",
		"TCACA_code_038_OhvqZtiPKr",
		"TCACA_code_036_lupO5WgNdG",
	}
	freePackageCodes = []string{
		"TCACA_code_001_PqouKr6QWV",
		"TCACA_code_008_cfWoLwvjU4",
		"TCACA_code_035_ArVxJcGDsm",
		"TCACA_code_006_DbXS0lrypC",
		"TCACA_code_039_KRcQj7wUat",
		"TCACA_code_040_mi9rCYg46x",
		"TCACA_code_007_nzdH5h4Nl0",
		"TCACA_code_028_NtpWi0jzXs",
		"TCACA_code_037_WxOD3MpI2o",
		"TCACA_code_029_6wCGEWquYy",
		"TCACA_code_030_BjSt89qTvr",
		"TCACA_code_053_E7ena9i4Ov",
	}
	planPackageCodes = map[string]bool{
		"TCACA_code_002_AkiJS3ZHF5": true,
		"TCACA_code_005_maRGyrHhw1": true,
		"TCACA_code_003_FAnt7lcmRT": true,
		"TCACA_code_023_4xbGhMrE6q": true,
		"TCACA_code_026_BaESVICNoi": true,
		"TCACA_code_027_0FCGVA6vSa": true,
		"TCACA_code_043_6oIkxT7Z0S": true,
		"TCACA_code_035_ArVxJcGDsm": true,
		"TCACA_code_039_KRcQj7wUat": true,
		"TCACA_code_040_mi9rCYg46x": true,
	}
	extraPackageCodes = map[string]bool{
		"TCACA_code_028_NtpWi0jzXs": true,
		"TCACA_code_037_WxOD3MpI2o": true,
		"TCACA_code_009_0XmEQc2xOf": true,
		"TCACA_code_038_OhvqZtiPKr": true,
		"TCACA_code_036_lupO5WgNdG": true,
		"TCACA_code_007_nzdH5h4Nl0": true,
		"TCACA_code_029_6wCGEWquYy": true,
		"TCACA_code_030_BjSt89qTvr": true,
		"TCACA_code_053_E7ena9i4Ov": true,
	}
	extraAIPackageCodes = map[string]bool{
		"TCACA_code_008_cfWoLwvjU4": true,
		"TCACA_code_006_DbXS0lrypC": true,
	}
	freeMonPackageCode = "TCACA_code_008_cfWoLwvjU4"
	dailyPackageCode   = "TCACA_code_001_PqouKr6QWV"
)

var beijingLocation = time.FixedZone("Asia/Shanghai", 8*3600)

// QuotaPackageInfo describes one active credit bucket or package.
type QuotaPackageInfo struct {
	Code        string  `json:"code"`
	Name        string  `json:"name,omitempty"`
	Category    string  `json:"category"` // plan | extra | enterprise | unknown
	Total       float64 `json:"total"`
	Used        float64 `json:"used"`
	Remaining   float64 `json:"remaining"`
	ExpiresAt   string  `json:"expires_at,omitempty"`
	CycleEndsAt string  `json:"cycle_ends_at,omitempty"`
	IsSlice     bool    `json:"is_slice,omitempty"`
}

// ExpiryDayBucket aggregates remaining non-slice credits expiring on a single CST calendar day.
type ExpiryDayBucket struct {
	Date        string  `json:"date"`
	ExpiresAt   string  `json:"expires_at"`
	Remaining   float64 `json:"remaining"`
	DailyDemand float64 `json:"daily_demand,omitempty"`
}

// QuotaSnapshot captures normalized account quota and credit balances.
type QuotaSnapshot struct {
	Site            string             `json:"site"`
	Scope           string             `json:"scope"` // personal | enterprise
	PlanCode        string             `json:"plan_code,omitempty"`
	PlanName        string             `json:"plan_name,omitempty"`
	IsPaid          bool               `json:"is_paid"`
	PlanTotal       float64            `json:"plan_total"`
	PlanUsed        float64            `json:"plan_used"`
	PlanRemain           float64            `json:"plan_remain"`
	ExtraTotal           float64            `json:"extra_total"`
	ExtraUsed            float64            `json:"extra_used"`
	ExtraRemain          float64            `json:"extra_remain"`
	ModelExclusiveRemain float64            `json:"model_exclusive_remaining,omitempty"`
	Total                float64            `json:"total"`
	Used            float64            `json:"used"`
	Remaining       float64            `json:"remaining"`
	ResetsAt        string             `json:"resets_at,omitempty"`
	ExpiringAt      string             `json:"expiring_at,omitempty"`
	ExpiringAmt     float64            `json:"expiring_amount,omitempty"`
	Expiring7dTotal float64            `json:"expiring_7d_total,omitempty"`
	ExpiryBuckets   []ExpiryDayBucket  `json:"expiry_buckets,omitempty"`
	Packages        []QuotaPackageInfo `json:"packages,omitempty"`
	FetchedAt       time.Time          `json:"fetched_at"`
}

// DailyActionResult captures the result of a daily check-in probe or claim.
type DailyActionResult struct {
	AuthIndex     string    `json:"auth_index"`
	AuthID        string    `json:"auth_id"`
	Label         string    `json:"label,omitempty"`
	Site          string    `json:"site"`
	Kind          string    `json:"kind"`    // checkin
	Outcome       string    `json:"outcome"` // claimed | done | pending | inactive | ineligible | failed
	Credit        float64   `json:"credit,omitempty"`
	StreakDays    int       `json:"streak_days,omitempty"`
	Message       string    `json:"message,omitempty"`
	GrowthSummary string    `json:"growth_summary,omitempty"`
	SessionKey    string    `json:"-"`
	PerformedAt   time.Time `json:"performed_at"`
}

func dailySessionKey(stored credential) string {
	var exp int64
	if !stored.ExpiresAt.IsZero() {
		exp = stored.ExpiresAt.UTC().Unix()
	}
	return strings.TrimSpace(stored.Generation) + ":" + strconv.FormatInt(exp, 10)
}

func nextBeijingDayStart(now time.Time) time.Time {
	local := now.In(beijingLocation)
	return time.Date(local.Year(), local.Month(), local.Day()+1, 0, 0, 0, 0, beijingLocation).UTC()
}

func isCheckinSecurityBlocked(msg string) bool {
	low := strings.ToLower(strings.TrimSpace(msg))
	if low == "" {
		return false
	}
	return strings.Contains(low, "blocked for security reasons") ||
		strings.Contains(low, "security reasons") ||
		strings.Contains(msg, "安全验证") ||
		strings.Contains(msg, "安全拦截") ||
		strings.Contains(msg, "风控") ||
		strings.Contains(msg, "请完成验证")
}

func (s *Service) isCheckinBlocked(key string, now time.Time) (time.Time, bool) {
	if s == nil || key == "" {
		return time.Time{}, false
	}
	s.billingMu.RLock()
	until := s.checkinBlockedUntil[key]
	s.billingMu.RUnlock()
	if until.IsZero() || !now.Before(until) {
		return time.Time{}, false
	}
	return until, true
}

func (s *Service) markCheckinBlocked(key string, until time.Time) {
	if s == nil || key == "" {
		return
	}
	s.billingMu.Lock()
	defer s.billingMu.Unlock()
	if s.checkinBlockedUntil == nil {
		s.checkinBlockedUntil = make(map[string]time.Time)
	}
	if cur := s.checkinBlockedUntil[key]; cur.After(until) {
		return
	}
	s.checkinBlockedUntil[key] = until
}

func isSessionDeadAPIError(err error) bool {
	apiErr, ok := err.(*apiCallError)
	if !ok {
		return false
	}
	return apiErr.code == 12153 || isDeadSessionRefreshMessage(apiErr.message)
}

// AccountBillingSnapshot caches the latest quota and daily action status for one credential.
type AccountBillingSnapshot struct {
	Quota       *QuotaSnapshot     `json:"quota,omitempty"`
	DailyStatus *DailyActionResult `json:"daily_status,omitempty"`
}

// QuotaDescribeResponse describes supported quota providers for CPA QuotaProvider RPC.
type QuotaDescribeResponse struct {
	SupportedProviders []string `json:"supported_providers,omitempty"`
	DisplayName        string   `json:"display_name,omitempty"`
	SupportsReset      bool     `json:"supports_reset,omitempty"`
}

type QuotaFetchRequest struct {
	AuthIndex      string            `json:"auth_index"`
	AuthID         string            `json:"auth_id"`
	Provider       string            `json:"provider"`
	StorageJSON    []byte            `json:"storage_json,omitempty"`
	Metadata       map[string]any    `json:"metadata,omitempty"`
	Attributes     map[string]string `json:"attributes,omitempty"`
	HostCallbackID string            `json:"host_callback_id,omitempty"`
}

type QuotaSubscription struct {
	Plan     string `json:"plan,omitempty"`
	TierName string `json:"tierName,omitempty"`
	TierID   string `json:"tierId,omitempty"`
}

type QuotaMetric struct {
	Key      string  `json:"key"`
	Label    string  `json:"label"`
	Value    float64 `json:"value"`
	Unit     string  `json:"unit,omitempty"`
	Format   string  `json:"format,omitempty"`
	Currency string  `json:"currency,omitempty"`
}

type QuotaGroup struct {
	DisplayName string        `json:"displayName,omitempty"`
	Buckets     []QuotaBucket `json:"buckets,omitempty"`
}

type QuotaBucket struct {
	Window            string  `json:"window,omitempty"`
	RemainingFraction float64 `json:"remainingFraction"`
	ResetTime         string  `json:"resetTime,omitempty"`
	Description       string  `json:"description,omitempty"`
}

type QuotaFetchResponse struct {
	Subscription       *QuotaSubscription `json:"subscription,omitempty"`
	Summary            []QuotaMetric      `json:"summary,omitempty"`
	ServerTimeOffsetMs int64              `json:"serverTimeOffsetMs,omitempty"`
	Groups             []QuotaGroup       `json:"groups,omitempty"`
}

type flexFloat float64

func (f *flexFloat) UnmarshalJSON(raw []byte) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) || bytes.Equal(trimmed, []byte(`""`)) {
		*f = 0
		return nil
	}
	if trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(trimmed, &s); err != nil {
			return err
		}
		s = strings.TrimSpace(s)
		if s == "" {
			*f = 0
			return nil
		}
		val, err := strconv.ParseFloat(s, 64)
		if err != nil || math.IsNaN(val) || math.IsInf(val, 0) {
			return fmt.Errorf("invalid numeric string %q", s)
		}
		*f = flexFloat(val)
		return nil
	}
	val, err := strconv.ParseFloat(string(trimmed), 64)
	if err != nil || math.IsNaN(val) || math.IsInf(val, 0) {
		return fmt.Errorf("invalid numeric value %s", string(trimmed))
	}
	*f = flexFloat(val)
	return nil
}

type billingFlight struct {
	done chan struct{}
	snap QuotaSnapshot
	err  error
}

type apiCallError struct {
	status             int
	code               int
	message            string
	invalidToken       bool
	unreadable         bool
	restricted         bool
	gatewayUnavailable bool
	retryAfter         string
}

func (e *apiCallError) Error() string {
	if strings.TrimSpace(e.message) != "" {
		return e.message
	}
	return fmt.Sprintf("WorkBuddy API failed (status=%d code=%d)", e.status, e.code)
}

func (s *Service) accountLock(key string) *sync.Mutex {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.acctLocks == nil {
		s.acctLocks = make(map[string]*sync.Mutex)
	}
	m := s.acctLocks[key]
	if m == nil {
		m = &sync.Mutex{}
		s.acctLocks[key] = m
	}
	return m
}

func accountBillingKey(authID, authIndex string) string {
	if trimmed := strings.TrimSpace(authID); trimmed != "" {
		return trimmed
	}
	return strings.TrimSpace(authIndex)
}

func (s *Service) invalidateBillingCache(keys ...string) {
	s.billingMu.Lock()
	defer s.billingMu.Unlock()
	for _, k := range keys {
		k = strings.TrimSpace(k)
		if k == "" {
			continue
		}
		delete(s.billingCache, k)
		delete(s.billingBackoff, k)
	}
}

func (s *Service) cacheQuota(key string, snap QuotaSnapshot) {
	if key == "" {
		return
	}
	s.billingMu.Lock()
	defer s.billingMu.Unlock()
	if s.billingCache == nil {
		s.billingCache = make(map[string]AccountBillingSnapshot)
	}
	cur := s.billingCache[key]
	snapCopy := snap
	cur.Quota = &snapCopy
	s.billingCache[key] = cur
}

// deductCachedCredits applies an optimistic local credit deduction to the
// cached quota snapshot so bursty concurrent paid requests within the TTL
// window trip min_credit_threshold before exhausting the account.
func (s *Service) deductCachedCredits(key string, amount float64) {
	key = strings.TrimSpace(key)
	if key == "" || amount <= 0 || math.IsNaN(amount) || math.IsInf(amount, 0) {
		return
	}
	s.billingMu.Lock()
	defer s.billingMu.Unlock()
	if s.billingCache == nil {
		return
	}
	cur, ok := s.billingCache[key]
	if !ok || cur.Quota == nil {
		return
	}
	if cur.Quota.Scope == "enterprise" && cur.Quota.Total <= 0 {
		return
	}
	q := *cur.Quota
	q.Used += amount
	q.Remaining = max(0, q.Remaining-amount)
	now := time.Now().UTC()
	if len(q.Packages) > 0 {
		pkgs := make([]QuotaPackageInfo, len(q.Packages))
		copy(pkgs, q.Packages)
		rem := amount
		for i := range pkgs {
			if rem <= 0 {
				break
			}
			if pkgs[i].Remaining <= 0 {
				continue
			}
			if pkgs[i].ExpiresAt != "" {
				if t, ok := parseBeijingTime(pkgs[i].ExpiresAt); ok && !t.After(now) {
					continue
				}
			}
			take := min(pkgs[i].Remaining, rem)
			pkgs[i].Remaining = max(0, pkgs[i].Remaining-take)
			pkgs[i].Used += take
			rem -= take
		}
		q.Packages = pkgs
	}
	if len(q.ExpiryBuckets) > 0 {
		buckets := make([]ExpiryDayBucket, 0, len(q.ExpiryBuckets))
		rem := amount
		for _, b := range q.ExpiryBuckets {
			if b.Remaining <= 0 {
				continue
			}
			if b.ExpiresAt != "" {
				if t, ok := parseBeijingTime(b.ExpiresAt); ok && !t.After(now) {
					continue
				}
			}
			if rem > 0 {
				take := min(b.Remaining, rem)
				b.Remaining = max(0, b.Remaining-take)
				rem -= take
			}
			if b.Remaining > 0 {
				buckets = append(buckets, b)
			}
		}
		q.ExpiryBuckets = recomputeExpiryBucketDemand(buckets, now)
		q.ExpiringAt, q.ExpiringAmt, q.Expiring7dTotal = summarizeExpiryBuckets(q.ExpiryBuckets, now)
	}
	cur.Quota = &q
	s.billingCache[key] = cur
}

// markCachedCreditsExhausted immediately zeroes the cached remaining balance
// when upstream reports 14018 (credit_package_exhausted), preventing further
// paid requests against the account until the snapshot expires or refreshes.
func (s *Service) markCachedCreditsExhausted(key string) {
	key = strings.TrimSpace(key)
	if key == "" {
		return
	}
	s.billingMu.Lock()
	defer s.billingMu.Unlock()
	if s.billingCache == nil {
		s.billingCache = make(map[string]AccountBillingSnapshot)
	}
	cur := s.billingCache[key]
	if cur.Quota != nil {
		q := *cur.Quota
		q.Remaining = 0
		q.FetchedAt = time.Now().UTC()
		cur.Quota = &q
	} else {
		cur.Quota = &QuotaSnapshot{
			Remaining: 0,
			FetchedAt: time.Now().UTC(),
		}
	}
	s.billingCache[key] = cur
}

func (s *Service) cacheDailyStatus(key string, res DailyActionResult) {
	if key == "" {
		return
	}
	s.billingMu.Lock()
	defer s.billingMu.Unlock()
	if s.billingCache == nil {
		s.billingCache = make(map[string]AccountBillingSnapshot)
	}
	cur := s.billingCache[key]
	resCopy := res
	cur.DailyStatus = &resCopy
	s.billingCache[key] = cur
}

func (s *Service) cachedBilling(key string) AccountBillingSnapshot {
	s.billingMu.RLock()
	defer s.billingMu.RUnlock()
	if s.billingCache == nil {
		return AccountBillingSnapshot{}
	}
	cur := s.billingCache[key]
	var out AccountBillingSnapshot
	if cur.Quota != nil {
		q := pruneExpiredQuotaSnapshot(*cur.Quota, time.Now().UTC())
		out.Quota = &q
	}
	if cur.DailyStatus != nil {
		d := *cur.DailyStatus
		out.DailyStatus = &d
	}
	return out
}

func (s *Service) fetchQuotaRPC(ctx context.Context, raw []byte, call func(string, []byte) ([]byte, error)) (QuotaFetchResponse, error) {
	var req QuotaFetchRequest
	if err := decode(raw, &req); err != nil {
		return QuotaFetchResponse{}, err
	}
	if strings.TrimSpace(req.AuthIndex) == "" && len(bytes.TrimSpace(req.StorageJSON)) == 0 {
		return QuotaFetchResponse{}, failure("invalid_request", "auth_index or storage_json is required", 400)
	}
	call = s.bindHostCall(call)
	snap, err := s.FetchAccountQuota(ctx, req.HostCallbackID, call, req.AuthIndex, req.StorageJSON)
	if err != nil {
		return QuotaFetchResponse{}, err
	}
	return quotaSnapshotToRPC(snap), nil
}

func parseBillingRetryAfter(retryAfter string) time.Duration {
	if retryAfter != "" {
		if secs, err := strconv.ParseInt(strings.TrimSpace(retryAfter), 10, 64); err == nil && secs > 0 {
			return min(max(time.Duration(secs)*time.Second, 5*time.Second), 6*time.Hour)
		}
		if when, err := http.ParseTime(retryAfter); err == nil {
			return min(max(time.Until(when), 5*time.Second), 6*time.Hour)
		}
	}
	return 0
}

// FetchAccountQuota queries WorkBuddy quota and package balances for a credential.
func (s *Service) FetchAccountQuota(ctx context.Context, callbackID string, call func(string, []byte) ([]byte, error), authIndex string, inlineStorage []byte) (QuotaSnapshot, error) {
	rec, err := s.resolveAuthRecord(ctx, callbackID, call, authIndex, inlineStorage)
	if err != nil {
		return QuotaSnapshot{}, err
	}
	billingKey := accountBillingKey(rec.Auth.ID, rec.AuthIndex)
	lockKey := rec.AuthIndex
	if lockKey == "" {
		lockKey = rec.Auth.ID
	}

	s.billingMu.Lock()
	if until := s.billingBackoff[billingKey]; !until.IsZero() && time.Now().Before(until) {
		if cur, ok := s.billingCache[billingKey]; ok && cur.Quota != nil {
			snap := *cur.Quota
			s.billingMu.Unlock()
			return pruneExpiredQuotaSnapshot(snap, time.Now()), nil
		}
		rem := max(int64(1), int64((time.Until(until)+time.Second-1)/time.Second))
		s.billingMu.Unlock()
		return QuotaSnapshot{}, &Error{
			Code:       "quota_rate_limited",
			Message:    "WorkBuddy quota endpoint is backing off after rate limit",
			HTTPStatus: http.StatusTooManyRequests,
			RetryAfter: strconv.FormatInt(rem, 10),
		}
	}
	if s.billingFlights == nil {
		s.billingFlights = make(map[string]*billingFlight)
	}
	if fl, ok := s.billingFlights[lockKey]; ok {
		s.billingMu.Unlock()
		select {
		case <-fl.done:
			return fl.snap, fl.err
		case <-ctx.Done():
			return QuotaSnapshot{}, failure("request_cancelled", "WorkBuddy quota request was cancelled or expired", 408)
		}
	}
	fl := &billingFlight{done: make(chan struct{})}
	s.billingFlights[lockKey] = fl
	s.billingMu.Unlock()

	defer func() {
		if r := recover(); r != nil {
			fl.err = failure("internal_error", "WorkBuddy quota fetch panicked", 500)
			s.billingMu.Lock()
			delete(s.billingFlights, lockKey)
			s.billingMu.Unlock()
			close(fl.done)
			panic(r)
		}
		s.billingMu.Lock()
		delete(s.billingFlights, lockKey)
		s.billingMu.Unlock()
		close(fl.done)
	}()

	mu := s.accountLock(lockKey)
	mu.Lock()
	defer mu.Unlock()

	snap, nextRec, rawErr := s.fetchQuotaWithRefreshRaw(ctx, callbackID, call, rec)
	if rawErr != nil {
		if apiErr, ok := rawErr.(*apiCallError); ok {
			wait := parseBillingRetryAfter(apiErr.retryAfter)
			if wait == 0 && apiErr.restricted {
				wait = 30 * time.Minute
			}
			if wait > 0 && billingKey != "" {
				s.billingMu.Lock()
				if s.billingBackoff == nil {
					s.billingBackoff = make(map[string]time.Time)
				}
				deadline := time.Now().Add(wait)
				if existing := s.billingBackoff[billingKey]; existing.Before(deadline) {
					s.billingBackoff[billingKey] = deadline
				}
				s.billingMu.Unlock()
			}
		}
		fl.err = toPublicError(rawErr)
		return QuotaSnapshot{}, fl.err
	}
	if billingKey != "" {
		s.billingMu.Lock()
		delete(s.billingBackoff, billingKey)
		s.billingMu.Unlock()
	}
	s.cacheQuota(accountBillingKey(nextRec.Auth.ID, nextRec.AuthIndex), snap)
	fl.snap = snap
	return snap, nil
}

func (s *Service) fetchQuotaWithRefresh(ctx context.Context, callbackID string, call func(string, []byte) ([]byte, error), rec hostAuthRecord) (QuotaSnapshot, hostAuthRecord, error) {
	snap, nextRec, err := s.fetchQuotaWithRefreshRaw(ctx, callbackID, call, rec)
	if err != nil {
		return QuotaSnapshot{}, nextRec, toPublicError(err)
	}
	return snap, nextRec, nil
}

func (s *Service) fetchQuotaWithRefreshRaw(ctx context.Context, callbackID string, call func(string, []byte) ([]byte, error), rec hostAuthRecord) (QuotaSnapshot, hostAuthRecord, error) {
	snap, err := fetchQuotaForRecord(ctx, callbackID, call, rec, time.Now())
	if err != nil && isAPIUnauthorized(err) {
		if refreshed, rErr := s.refreshAndSaveRecord(ctx, callbackID, call, rec); rErr == nil {
			rec = refreshed
			snap, err = fetchQuotaForRecord(ctx, callbackID, call, rec, time.Now())
		}
	}
	if err != nil {
		return QuotaSnapshot{}, rec, err
	}
	return snap, rec, nil
}

type summaryPackageDTO struct {
	PackageCode         string    `json:"PackageCode"`
	PackageName         string    `json:"PackageName"`
	CapacityUnit        string    `json:"CapacityUnit"`
	OriginUnit          string    `json:"OriginUnit"`
	CycleTotalCapacity  flexFloat `json:"CycleTotalCapacity"`
	CycleUsedCapacity   flexFloat `json:"CycleUsedCapacity"`
	CycleRemainCapacity flexFloat `json:"CycleRemainCapacity"`
	CycleFrozenCapacity flexFloat `json:"CycleFrozenCapacity"`
}

type creditGroupDTO struct {
	Kind                string    `json:"Kind"`
	CycleTotalCapacity  flexFloat `json:"CycleTotalCapacity"`
	CycleUsedCapacity   flexFloat `json:"CycleUsedCapacity"`
	CycleRemainCapacity flexFloat `json:"CycleRemainCapacity"`
	CycleFrozenCapacity flexFloat `json:"CycleFrozenCapacity"`
}

type resourceSummaryDTO struct {
	IsPaidUser              bool                `json:"IsPaidUser"`
	ProTrialStatus          json.RawMessage     `json:"ProTrialStatus,omitempty"`
	SubscriptionPackageCode string              `json:"SubscriptionPackageCode"`
	SubscriptionPackageName string              `json:"SubscriptionPackageName"`
	TotalCredits            *flexFloat          `json:"TotalCredits"`
	Packages                []summaryPackageDTO `json:"Packages"`
	CreditGroups            []creditGroupDTO    `json:"CreditGroups"`
}

// effectiveCycleUsed avoids double-counting CycleFrozenCapacity when remain
// already reflects the frozen portion (total - used - remain ≈ frozen).
func effectiveCycleUsed(total, used, remain, frozen float64) float64 {
	if frozen <= 0 || total <= 0 {
		return used
	}
	if math.Abs((total-used-remain)-frozen) < 0.01 {
		return math.Max(0, total-remain)
	}
	return math.Min(total, used+frozen)
}

type slicePeriodDetailDTO struct {
	SlicePeriodCapacitySizePrecise   flexFloat `json:"SlicePeriodCapacitySizePrecise"`
	SlicePeriodCapacityRemainPrecise flexFloat `json:"SlicePeriodCapacityRemainPrecise"`
}

type resourcePackageDTO struct {
	PackageCode              string                 `json:"PackageCode"`
	PackageName              string                 `json:"PackageName"`
	CapacityUnit             string                 `json:"CapacityUnit"`
	OriginUnit               string                 `json:"OriginUnit"`
	CapacityType             json.RawMessage        `json:"CapacityType"`
	DeductionEndTime         json.RawMessage        `json:"DeductionEndTime"`
	ExpiredTime              json.RawMessage        `json:"ExpiredTime"`
	CycleStartTime           string                 `json:"CycleStartTime"`
	CycleEndTime             json.RawMessage        `json:"CycleEndTime"`
	CycleCapacitySizePrecise flexFloat              `json:"CycleCapacitySizePrecise"`
	CycleCapacityRemain      flexFloat              `json:"CycleCapacityRemain"`
	CycleCapacityRemainPrec  flexFloat              `json:"CycleCapacityRemainPrecise"`
	SlicePeriodUsageDetails  []slicePeriodDetailDTO `json:"SlicePeriodUsageDetails"`
}

func isResourcePointUnit(capacityUnit, originUnit string) bool {
	for _, u := range []string{capacityUnit, originUnit} {
		low := strings.ToLower(strings.TrimSpace(u))
		if low == "point" || low == "points" {
			return true
		}
	}
	return false
}

type enterpriseUsageDTO struct {
	LimitNum       flexFloat `json:"limitNum"`
	Credit         flexFloat `json:"credit"`
	CycleStartTime string    `json:"cycleStartTime"`
	CycleResetTime string    `json:"cycleResetTime"`
}

func fetchQuotaForRecord(ctx context.Context, callbackID string, call func(string, []byte) ([]byte, error), rec hostAuthRecord, now time.Time) (QuotaSnapshot, error) {
	if rec.Stored.EnterpriseID != "" {
		var ent enterpriseUsageDTO
		if _, err := callWorkBuddyAPI(ctx, rec, callbackID, call, http.MethodPost, enterpriseUsagePath, []byte("{}"), &ent); err != nil {
			return QuotaSnapshot{}, err
		}
		return buildEnterpriseQuotaSnapshot(rec, ent, now), nil
	}
	var summary resourceSummaryDTO
	if _, err := callWorkBuddyAPI(ctx, rec, callbackID, call, http.MethodPost, resourceSummaryPath, []byte("{}"), &summary); err != nil {
		return QuotaSnapshot{}, err
	}

	packages, pkgErr := fetchDetailPackages(ctx, rec, callbackID, call, now)
	if pkgErr != nil && isAPIUnauthorized(pkgErr) {
		return QuotaSnapshot{}, pkgErr
	}
	return buildPersonalQuotaSnapshot(rec, summary, packages, now), nil
}

func fetchDetailPackages(ctx context.Context, rec hostAuthRecord, callbackID string, call func(string, []byte) ([]byte, error), now time.Time) ([]resourcePackageDTO, error) {
	day := now.In(beijingLocation).Format("2006-01-02")
	queries := []struct {
		path string
		body func(page int) map[string]any
	}{
		{
			path: resourcePaidPackagesPath,
			body: func(page int) map[string]any {
				return map[string]any{
					"PackageCodes":  paidPackageCodes,
					"NeedRenewInfo": true,
					"PageNumber":    page,
					"PageSize":      200,
					"Status":        []int{0, 3},
				}
			},
		},
		{
			path: resourceFreePackagesPath,
			body: func(page int) map[string]any {
				return map[string]any{
					"PackageCodes":         freePackageCodes,
					"SlicePeriodStartTime": day + " 00:00:00",
					"SlicePeriodEndTime":   day + " 23:59:59",
					"PageNumber":           page,
					"PageSize":             200,
					"Status":               []int{0, 3},
				}
			},
		},
	}

	var out []resourcePackageDTO
	for _, q := range queries {
		queryCount := 0
		for page := 1; page <= 10; page++ {
			payload, err := json.Marshal(q.body(page))
			if err != nil {
				return out, err
			}
			var pageResp struct {
				Accounts   []resourcePackageDTO `json:"Accounts"`
				TotalCount json.RawMessage      `json:"TotalCount"`
			}
			if _, err := callWorkBuddyAPI(ctx, rec, callbackID, call, http.MethodPost, q.path, payload, &pageResp); err != nil {
				return out, err
			}
			out = append(out, pageResp.Accounts...)
			queryCount += len(pageResp.Accounts)
			totalCount := parseFlexInt(pageResp.TotalCount)
			if len(pageResp.Accounts) < 200 || (totalCount > 0 && queryCount >= totalCount) {
				break
			}
		}
	}
	return out, nil
}

func buildEnterpriseQuotaSnapshot(rec hostAuthRecord, ent enterpriseUsageDTO, now time.Time) QuotaSnapshot {
	used := math.Max(0, float64(ent.Credit))
	unlimited := float64(ent.LimitNum) < 0
	total := 0.0
	remain := 0.0
	planName := "Enterprise"
	if unlimited {
		planName = "Enterprise (Unlimited)"
	} else {
		total = float64(ent.LimitNum)
		remain = math.Max(0, total-used)
	}
	var resetsAt string
	if t, ok := parseBeijingTime(ent.CycleResetTime); ok {
		resetsAt = t.UTC().Format(time.RFC3339)
	}
	snap := QuotaSnapshot{
		Site:       rec.Site.id,
		Scope:      "enterprise",
		PlanName:   planName,
		IsPaid:     true,
		PlanTotal:  total,
		PlanUsed:   used,
		PlanRemain: remain,
		Total:      total,
		Used:       used,
		Remaining:  remain,
		ResetsAt:   resetsAt,
		FetchedAt:  now.UTC(),
	}
	if total > 0 {
		snap.Packages = []QuotaPackageInfo{{
			Code:        "enterprise",
			Name:        "Enterprise Credits",
			Category:    "enterprise",
			Total:       total,
			Used:        used,
			Remaining:   remain,
			CycleEndsAt: resetsAt,
		}}
	}
	return snap
}

func buildPersonalQuotaSnapshot(rec hostAuthRecord, sum resourceSummaryDTO, packages []resourcePackageDTO, now time.Time) QuotaSnapshot {
	isIntl := rec.Site.id == "workbuddy-ai"
	isPlanCode := func(code string) bool {
		if code == "" {
			return false
		}
		if code == sum.SubscriptionPackageCode || planPackageCodes[code] {
			return true
		}
		return !isIntl && code == freeMonPackageCode
	}
	isExtraCode := func(code string) bool {
		if extraPackageCodes[code] || code == dailyPackageCode {
			return true
		}
		return isIntl && extraAIPackageCodes[code]
	}

	var planTotal, planUsed, extraTotal, extraUsed, modelExclusiveRemain float64
	hasGroups := false
	hasPlanGroup := false
	hasExtraGroup := false
	seenKinds := make(map[string]bool, len(sum.CreditGroups))
	for _, g := range sum.CreditGroups {
		kind := strings.TrimSpace(g.Kind)
		if kind != "" {
			if seenKinds[kind] {
				continue
			}
			seenKinds[kind] = true
		}
		if g.CycleTotalCapacity <= 0 && g.CycleUsedCapacity <= 0 && g.CycleRemainCapacity <= 0 && g.CycleFrozenCapacity <= 0 {
			continue
		}
		effUsed := effectiveCycleUsed(float64(g.CycleTotalCapacity), float64(g.CycleUsedCapacity), float64(g.CycleRemainCapacity), float64(g.CycleFrozenCapacity))
		if kind == "model_exclusive" {
			rem := float64(g.CycleRemainCapacity)
			if rem <= 0 && float64(g.CycleTotalCapacity) > effUsed {
				rem = float64(g.CycleTotalCapacity) - effUsed
			}
			modelExclusiveRemain += math.Max(0, rem)
			continue
		}
		hasGroups = true
		if kind == "plan_base" {
			hasPlanGroup = true
			planTotal += float64(g.CycleTotalCapacity)
			planUsed += effUsed
		} else {
			hasExtraGroup = true
			extraTotal += float64(g.CycleTotalCapacity)
			extraUsed += effUsed
		}
	}

	summedCodes := make(map[string]bool, len(sum.Packages))
	var prepaidRemain float64
	for _, p := range sum.Packages {
		if isResourcePointUnit(p.CapacityUnit, p.OriginUnit) {
			continue
		}
		if p.CycleTotalCapacity > 0 {
			isPlan := isPlanCode(p.PackageCode)
			effUsed := effectiveCycleUsed(float64(p.CycleTotalCapacity), float64(p.CycleUsedCapacity), float64(p.CycleRemainCapacity), float64(p.CycleFrozenCapacity))
			if isPlan && (!hasGroups || !hasPlanGroup) {
				planTotal += float64(p.CycleTotalCapacity)
				planUsed += effUsed
				if p.PackageCode != "" {
					summedCodes[p.PackageCode] = true
				}
			} else if !isPlan && (!hasGroups || !hasExtraGroup) {
				extraTotal += float64(p.CycleTotalCapacity)
				extraUsed += effUsed
				if p.PackageCode != "" {
					summedCodes[p.PackageCode] = true
				}
			} else if p.PackageCode != "" && hasGroups {
				summedCodes[p.PackageCode] = true
			}
		} else if p.CycleRemainCapacity > 0 {
			prepaidRemain += float64(p.CycleRemainCapacity)
		}
	}

	var packageInfos []QuotaPackageInfo
	var soonestExpiry time.Time
	var expiringAmt float64
	var resetsAt string

	for _, p := range packages {
		if isResourcePointUnit(p.CapacityUnit, p.OriginUnit) {
			continue
		}
		isSlice := strings.Trim(string(bytes.TrimSpace(p.CapacityType)), `"`) == "4"
		endTime := packageEndTime(p)
		if !endTime.IsZero() && !endTime.After(now) {
			continue
		}

		var pTotal, pRemain float64
		if isSlice && len(p.SlicePeriodUsageDetails) == 1 {
			pTotal = float64(p.SlicePeriodUsageDetails[0].SlicePeriodCapacitySizePrecise)
			pRemain = math.Min(pTotal, float64(p.SlicePeriodUsageDetails[0].SlicePeriodCapacityRemainPrecise))
		} else {
			pTotal = float64(p.CycleCapacitySizePrecise)
			if p.CycleCapacityRemainPrec > 0 {
				pRemain = float64(p.CycleCapacityRemainPrec)
			} else {
				pRemain = float64(p.CycleCapacityRemain)
			}
			if pTotal > 0 {
				pRemain = math.Min(pTotal, pRemain)
			}
		}

		if isExtraCode(p.PackageCode) && !summedCodes[p.PackageCode] && pTotal > 0 {
			extraTotal += pTotal
			extraUsed += math.Max(0, pTotal-pRemain)
		}

		if pRemain > 0 && !endTime.IsZero() && !isSlice && p.PackageCode != dailyPackageCode && (summedCodes[p.PackageCode] || isExtraCode(p.PackageCode)) {
			if soonestExpiry.IsZero() || endTime.Before(soonestExpiry) {
				soonestExpiry = endTime
				expiringAmt = pRemain
			} else if endTime.Equal(soonestExpiry) {
				expiringAmt += pRemain
			}
		}

		if sum.SubscriptionPackageCode != "" && p.PackageCode == sum.SubscriptionPackageCode {
			if cycleEnd, ok := parseFlexiblePackageTime(p.CycleEndTime); ok && cycleEnd.After(now) {
				resetsAt = cycleEnd.UTC().Format(time.RFC3339)
			}
		} else if sum.SubscriptionPackageCode == "" && resetsAt == "" && isSlice {
			if cycleEnd, ok := parseFlexiblePackageTime(p.CycleEndTime); ok && cycleEnd.After(now) {
				resetsAt = cycleEnd.UTC().Format(time.RFC3339)
			}
		}

		if pTotal > 0 || pRemain > 0 {
			cat := "unknown"
			switch {
			case isPlanCode(p.PackageCode):
				cat = "plan"
			case isExtraCode(p.PackageCode):
				cat = "extra"
			}
			info := QuotaPackageInfo{
				Code:      p.PackageCode,
				Name:      p.PackageName,
				Category:  cat,
				Total:     pTotal,
				Used:      math.Max(0, pTotal-pRemain),
				Remaining: pRemain,
				IsSlice:   isSlice,
			}
			if !endTime.IsZero() {
				info.ExpiresAt = endTime.UTC().Format(time.RFC3339)
			}
			if cycleEnd, ok := parseFlexiblePackageTime(p.CycleEndTime); ok {
				info.CycleEndsAt = cycleEnd.UTC().Format(time.RFC3339)
			}
			packageInfos = append(packageInfos, info)
		}
	}

	if prepaidRemain > 0 {
		extraTotal += prepaidRemain
	}

	planRemain := math.Max(0, planTotal-planUsed)
	extraRemain := math.Max(0, extraTotal-extraUsed)
	total := planTotal + extraTotal
	used := planUsed + extraUsed
	remain := math.Max(0, total-used)

	planName := strings.TrimSpace(sum.SubscriptionPackageName)
	if planName == "" {
		if sum.IsPaidUser {
			planName = "Paid"
		} else {
			planName = "Free"
		}
	}
	var expiringAt string
	if !soonestExpiry.IsZero() {
		expiringAt = soonestExpiry.UTC().Format(time.RFC3339)
	}
	expiryBuckets := buildExpiryBucketsFromPackages(packageInfos, now)
	if len(expiryBuckets) > 0 {
		bExpAt, bExpAmt, b7d := summarizeExpiryBuckets(expiryBuckets, now)
		if bExpAt != "" {
			expiringAt = bExpAt
			expiringAmt = bExpAmt
		}
		return QuotaSnapshot{
			Site:            rec.Site.id,
			Scope:           "personal",
			PlanCode:        sum.SubscriptionPackageCode,
			PlanName:        planName,
			IsPaid:          sum.IsPaidUser,
			PlanTotal:       planTotal,
			PlanUsed:        planUsed,
			PlanRemain:      planRemain,
			ExtraTotal:           extraTotal,
			ExtraUsed:            extraUsed,
			ExtraRemain:          extraRemain,
			ModelExclusiveRemain: modelExclusiveRemain,
			Total:                total,
			Used:            used,
			Remaining:       remain,
			ResetsAt:        resetsAt,
			ExpiringAt:      expiringAt,
			ExpiringAmt:     expiringAmt,
			Expiring7dTotal: b7d,
			ExpiryBuckets:   expiryBuckets,
			Packages:        packageInfos,
			FetchedAt:       now.UTC(),
		}
	}

	return QuotaSnapshot{
		Site:        rec.Site.id,
		Scope:       "personal",
		PlanCode:    sum.SubscriptionPackageCode,
		PlanName:    planName,
		IsPaid:      sum.IsPaidUser,
		PlanTotal:   planTotal,
		PlanUsed:    planUsed,
		PlanRemain:  planRemain,
		ExtraTotal:           extraTotal,
		ExtraUsed:            extraUsed,
		ExtraRemain:          extraRemain,
		ModelExclusiveRemain: modelExclusiveRemain,
		Total:                total,
		Used:        used,
		Remaining:   remain,
		ResetsAt:    resetsAt,
		ExpiringAt:  expiringAt,
		ExpiringAmt: expiringAmt,
		Packages:    packageInfos,
		FetchedAt:   now.UTC(),
	}
}

func quotaSnapshotToRPC(snap QuotaSnapshot) QuotaFetchResponse {
	tierName := "Free"
	if snap.IsPaid {
		tierName = "Pro"
	}
	if snap.Scope == "enterprise" {
		tierName = "Enterprise"
	}
	resp := QuotaFetchResponse{
		Subscription: &QuotaSubscription{
			Plan:     snap.PlanName,
			TierName: tierName,
			TierID:   snap.PlanCode,
		},
		Summary: []QuotaMetric{
			{Key: "remaining_credits", Label: "Remaining Credits", Value: snap.Remaining, Unit: "credits", Format: "number"},
			{Key: "total_credits", Label: "Total Credits", Value: snap.Total, Unit: "credits", Format: "number"},
			{Key: "used_credits", Label: "Used Credits", Value: snap.Used, Unit: "credits", Format: "number"},
			{Key: "extra_remaining_credits", Label: "Bonus & Check-in Credits", Value: snap.ExtraRemain, Unit: "credits", Format: "number"},
		},
	}

	var buckets []QuotaBucket
	if snap.PlanTotal > 0 {
		buckets = append(buckets, QuotaBucket{
			Window:            "标准额度",
			RemainingFraction: clampFraction(snap.PlanRemain / snap.PlanTotal),
			ResetTime:         snap.ResetsAt,
			Description:       fmt.Sprintf("标准 %.2f / %.2f", snap.PlanRemain, snap.PlanTotal),
		})
	}
	if snap.ExtraTotal > 0 {
		buckets = append(buckets, QuotaBucket{
			Window:            "额外额度",
			RemainingFraction: clampFraction(snap.ExtraRemain / snap.ExtraTotal),
			ResetTime:         snap.ExpiringAt,
			Description:       fmt.Sprintf("额外 %.2f / %.2f", snap.ExtraRemain, snap.ExtraTotal),
		})
	}
	if len(buckets) > 0 {
		resp.Groups = []QuotaGroup{{DisplayName: "WorkBuddy Credits", Buckets: buckets}}
	}
	return resp
}

func clampFraction(v float64) float64 {
	if math.IsNaN(v) || v < 0 {
		return 0
	}
	if v > 1 {
		return 1
	}
	return v
}

// ProbeAccountDailyStatus inspects today's check-in status without mutating.
func (s *Service) ProbeAccountDailyStatus(ctx context.Context, callbackID string, call func(string, []byte) ([]byte, error), rec hostAuthRecord) (DailyActionResult, hostAuthRecord, error) {
	res, nextRec, err := s.probeCheckin(ctx, callbackID, call, rec)
	if err == nil {
		s.cacheDailyStatus(accountBillingKey(nextRec.Auth.ID, nextRec.AuthIndex), res)
	}
	return res, nextRec, err
}

// RunAccountCheckin executes daily check-in for a domestic or international WorkBuddy credential.
func (s *Service) RunAccountCheckin(ctx context.Context, callbackID string, call func(string, []byte) ([]byte, error), authIndex string) (DailyActionResult, error) {
	return s.RunAccountCheckinWithGrowth(ctx, callbackID, call, authIndex, false)
}

func (s *Service) RunAccountCheckinWithGrowth(ctx context.Context, callbackID string, call func(string, []byte) ([]byte, error), authIndex string, includeGrowth bool) (DailyActionResult, error) {
	rec, err := s.resolveAuthRecord(ctx, callbackID, call, authIndex, nil)
	if err != nil {
		return DailyActionResult{}, err
	}
	return s.runAccountCheckinRecordWithGrowth(ctx, callbackID, call, rec, includeGrowth), nil
}

func (s *Service) runAccountCheckinRecord(ctx context.Context, callbackID string, call func(string, []byte) ([]byte, error), rec hostAuthRecord) DailyActionResult {
	return s.runAccountCheckinRecordWithGrowth(ctx, callbackID, call, rec, false)
}

func (s *Service) runAccountCheckinRecordWithGrowth(ctx context.Context, callbackID string, call func(string, []byte) ([]byte, error), rec hostAuthRecord, includeGrowth bool) DailyActionResult {
	mu := s.accountLock(rec.AuthIndex)
	mu.Lock()
	defer mu.Unlock()

	res, nextRec := s.executeCheckin(ctx, callbackID, call, rec)
	res.SessionKey = dailySessionKey(nextRec.Stored)
	sessionDead := strings.Contains(res.Message, "12153")
	restricted := strings.Contains(res.Message, "11140") || strings.Contains(res.Message, "风控")
	if (includeGrowth || s.Config().GrowthTasksEnabled) && res.Outcome != "failed" && !restricted && !sessionDead && nextRec.Stored.EnterpriseID == "" {
		res.GrowthSummary = s.runSafeGrowthTasks(ctx, callbackID, call, nextRec)
	}
	s.cacheDailyStatus(accountBillingKey(nextRec.Auth.ID, nextRec.AuthIndex), res)
	if !sessionDead && (res.Outcome == "claimed" || res.Outcome == "done") {
		if snap, _, qErr := s.fetchQuotaWithRefresh(ctx, callbackID, call, nextRec); qErr == nil {
			s.cacheQuota(accountBillingKey(nextRec.Auth.ID, nextRec.AuthIndex), snap)
		}
	}
	return res
}

type checkinStatusDTO struct {
	Active           *bool     `json:"active"`
	TodayCheckedIn   *bool     `json:"today_checked_in"`
	TodayCheckedInCC *bool     `json:"todayCheckedIn"`
	TodayCredit      flexFloat `json:"today_credit"`
	DailyCredit      flexFloat `json:"daily_credit"`
	StreakDays       int       `json:"streak_days"`
}

type checkinResultDTO struct {
	Credit        flexFloat `json:"credit"`
	StreakDays    int       `json:"streak_days"`
	Message       string    `json:"message"`
	CreditDelayed bool      `json:"credit_delayed"`
}

func isAlreadyCheckedInMessage(msg string) bool {
	low := strings.ToLower(strings.TrimSpace(msg))
	if low == "" {
		return true
	}
	return strings.Contains(low, "已签") || strings.Contains(low, "已领") || strings.Contains(low, "already")
}

func checkinStatusPathForSite(siteID string) string {
	if siteID == "workbuddy-ai" {
		return intlCheckinStatusAltPath
	}
	return checkinStatusPath
}

func (s *Service) probeCheckin(ctx context.Context, callbackID string, call func(string, []byte) ([]byte, error), rec hostAuthRecord) (DailyActionResult, hostAuthRecord, error) {
	now := time.Now().UTC()
	res := DailyActionResult{
		AuthIndex:   rec.AuthIndex,
		AuthID:      rec.Auth.ID,
		Label:       rec.Auth.Label,
		Site:        rec.Site.id,
		Kind:        "checkin",
		PerformedAt: now,
	}
	if rec.Stored.EnterpriseID != "" {
		res.Outcome = "ineligible"
		res.Message = "企业账号不参与个人每日签到"
		return res, rec, nil
	}
	res.SessionKey = dailySessionKey(rec.Stored)
	statusPath := checkinStatusPathForSite(rec.Site.id)
	var st checkinStatusDTO
	_, err := s.callWorkBuddyAPIWithDevice(ctx, rec, callbackID, call, http.MethodPost, statusPath, []byte("{}"), &st)
	if err != nil && isAPIUnauthorized(err) && (s.gateway401 == nil || s.gateway401.claim(rec.Auth.ID, time.Now())) {
		if refreshed, rErr := s.refreshAndSaveRecord(ctx, callbackID, call, rec); rErr == nil {
			rec = refreshed
			_, err = s.callWorkBuddyAPIWithDevice(ctx, rec, callbackID, call, http.MethodPost, statusPath, []byte("{}"), &st)
		}
	}
	if err != nil {
		if isSessionDeadAPIError(err) {
			s.sessionDead.recordHit(rec.Site.id, rec.Auth.ID, time.Now())
			s.probeSessionStatusAsync(rec.Auth.ID, rec.Site, rec.Stored, callbackID, call)
			res.Outcome = "failed"
			res.Message = "会话已失效 (12153)，请重新登录"
			return res, rec, err
		}
		if apiErr, ok := err.(*apiCallError); ok && (apiErr.code == 1001 || apiErr.code == 14001 || (apiErr.code == 10001 && isAlreadyCheckedInMessage(apiErr.message))) {
			res.Outcome = "done"
			res.Message = "今日已签到"
			return res, rec, nil
		}
		return res, rec, err
	}
	if st.Active == nil {
		return res, rec, &apiCallError{status: http.StatusBadGateway, unreadable: true, message: "checkin-activity-status missing active field"}
	}
	if !*st.Active {
		res.Outcome = "inactive"
		res.Message = "当前签到活动未开启"
		return res, rec, nil
	}
	if st.TodayCheckedIn == nil && st.TodayCheckedInCC == nil {
		return res, rec, &apiCallError{status: http.StatusBadGateway, unreadable: true, message: "checkin-activity-status missing today_checked_in field"}
	}
	checked := (st.TodayCheckedIn != nil && *st.TodayCheckedIn) || (st.TodayCheckedInCC != nil && *st.TodayCheckedInCC)
	credit := float64(st.TodayCredit)
	if credit <= 0 {
		credit = float64(st.DailyCredit)
	}
	res.Credit = credit
	res.StreakDays = st.StreakDays
	if checked {
		res.Outcome = "done"
		res.Message = "今日已签到"
	} else {
		res.Outcome = "pending"
		res.Message = "今日待签到"
	}
	return res, rec, nil
}

func (s *Service) executeCheckin(ctx context.Context, callbackID string, call func(string, []byte) ([]byte, error), rec hostAuthRecord) (DailyActionResult, hostAuthRecord) {
	if rec.Stored.EnterpriseID != "" {
		return DailyActionResult{
			AuthIndex:   rec.AuthIndex,
			AuthID:      rec.Auth.ID,
			Label:       rec.Auth.Label,
			Site:        rec.Site.id,
			Kind:        "checkin",
			Outcome:     "ineligible",
			Message:     "企业账号不参与个人每日签到",
			PerformedAt: time.Now().UTC(),
		}, rec
	}
	blockKey := accountBillingKey(rec.Auth.ID, rec.AuthIndex)
	if until, blocked := s.isCheckinBlocked(blockKey, time.Now()); blocked {
		return DailyActionResult{
			AuthIndex:   rec.AuthIndex,
			AuthID:      rec.Auth.ID,
			Label:       rec.Auth.Label,
			Site:        rec.Site.id,
			Kind:        "checkin",
			Outcome:     "failed",
			Message:     fmt.Sprintf("签到触发安全风控，已暂停至 %s", until.In(beijingLocation).Format("2006-01-02 15:04 CST")),
			SessionKey:  dailySessionKey(rec.Stored),
			PerformedAt: time.Now().UTC(),
		}, rec
	}
	res, rec, err := s.probeCheckin(ctx, callbackID, call, rec)
	if err != nil {
		res.Outcome = "failed"
		if isSessionDeadAPIError(err) {
			res.Message = "会话已失效 (12153)，请重新登录"
		} else {
			res.Message = err.Error()
		}
		res.PerformedAt = time.Now().UTC()
		return res, rec
	}
	if res.Outcome == "done" || res.Outcome == "inactive" || res.Outcome == "ineligible" {
		return res, rec
	}

	const maxAttempts = 3
	for attempt := range maxAttempts {
		var got checkinResultDTO
		rawPayload, err := s.callWorkBuddyAPIWithDevice(ctx, rec, callbackID, call, http.MethodPost, dailyCheckinPath, []byte("{}"), &got)
		if err != nil && rec.Site.id == "workbuddy-ai" {
			if apiErr, ok := err.(*apiCallError); ok && apiErr.status == http.StatusNotFound {
				rawPayload, err = s.callWorkBuddyAPIWithDevice(ctx, rec, callbackID, call, http.MethodPost, intlDailyCheckinAltPath, []byte("{}"), &got)
			}
		}
		if err == nil {
			if bytes.Equal(bytes.TrimSpace(rawPayload), []byte("null")) {
				res.Outcome = "done"
				res.Message = "今日已签到"
				res.PerformedAt = time.Now().UTC()
				return res, rec
			}
			res.Outcome = "claimed"
			res.Credit = float64(got.Credit)
			res.StreakDays = got.StreakDays
			if strings.TrimSpace(got.Message) != "" {
				res.Message = got.Message
			} else if res.Credit > 0 {
				res.Message = fmt.Sprintf("签到成功，获得 %.0f 积分", res.Credit)
			} else if got.CreditDelayed {
				res.Message = "签到成功，积分稍后到账"
			} else {
				res.Message = "签到成功"
			}
			res.PerformedAt = time.Now().UTC()
			return res, rec
		}

		apiErr, ok := err.(*apiCallError)
		if !ok {
			res.Outcome = "failed"
			res.Message = err.Error()
			res.PerformedAt = time.Now().UTC()
			return res, rec
		}

		if isSessionDeadAPIError(apiErr) {
			s.sessionDead.recordHit(rec.Site.id, rec.Auth.ID, time.Now())
			s.probeSessionStatusAsync(rec.Auth.ID, rec.Site, rec.Stored, callbackID, call)
			res.Outcome = "failed"
			res.Message = "会话已失效 (12153)，请重新登录"
			res.PerformedAt = time.Now().UTC()
			return res, rec
		}

		if apiErr.code == 11140 || apiErr.restricted {
			s.noteSiteRestriction(rec.Site.id, rec.Auth.ID, call, callbackID)
			res.Outcome = "failed"
			res.Message = "账号遇到 11140 风控，已停止签到"
			res.PerformedAt = time.Now().UTC()
			return res, rec
		}

		if isCheckinSecurityBlocked(apiErr.message) {
			until := nextBeijingDayStart(time.Now())
			s.markCheckinBlocked(blockKey, until)
			res.Outcome = "failed"
			res.Message = fmt.Sprintf("签到触发安全风控，已暂停至 %s", until.In(beijingLocation).Format("2006-01-02 15:04 CST"))
			res.PerformedAt = time.Now().UTC()
			return res, rec
		}

		// Concurrency edge case: 429 + code 10001 ("请求处理中") -> wait 3s and re-probe status.
		if apiErr.status == http.StatusTooManyRequests && (apiErr.code == 10001 || strings.Contains(apiErr.message, "请求处理中")) {
			wait := 3 * time.Second
			if testing.Testing() {
				wait = 10 * time.Millisecond
			}
			if sleepCtx(ctx, wait) == nil {
				if probed, nextRec, probeErr := s.probeCheckin(ctx, callbackID, call, rec); probeErr == nil {
					if probed.Outcome == "done" {
						return probed, nextRec
					}
					rec = nextRec
					if attempt+1 < maxAttempts {
						continue
					}
				}
			}
		}

		if (apiErr.status == http.StatusBadRequest || apiErr.status == http.StatusConflict) &&
			strings.TrimSpace(apiErr.message) != "" && isAlreadyCheckedInMessage(apiErr.message) {
			res.Outcome = "done"
			res.Message = "今日已签到"
			res.PerformedAt = time.Now().UTC()
			return res, rec
		}

		switch apiErr.code {
		case 1001, 14001:
			res.Outcome = "done"
			res.Message = "今日已签到"
			res.PerformedAt = time.Now().UTC()
			return res, rec
		case 10001:
			// Upstream uses 10001 for both "already checked in" and transient
			// "please retry later"; only treat it as done on matching text.
			if isAlreadyCheckedInMessage(apiErr.message) {
				res.Outcome = "done"
				res.Message = "今日已签到"
				res.PerformedAt = time.Now().UTC()
				return res, rec
			}
			if attempt+1 < maxAttempts {
				if sleepCtx(ctx, checkinRetryDelay(attempt)) != nil {
					res.Outcome = "failed"
					res.Message = "签到请求已取消"
					res.PerformedAt = time.Now().UTC()
					return res, rec
				}
				continue
			}
			res.Outcome = "failed"
			res.Message = nonEmptyOr(apiErr.message, "签到瞬时失败，请稍后重试")
			res.PerformedAt = time.Now().UTC()
			return res, rec
		case 1002:
			res.Outcome = "ineligible"
			res.Message = nonEmptyOr(apiErr.message, "当前账号暂不具备签到资格")
			res.PerformedAt = time.Now().UTC()
			return res, rec
		case 1003:
			res.Outcome = "inactive"
			res.Message = nonEmptyOr(apiErr.message, "当前签到活动未开启")
			res.PerformedAt = time.Now().UTC()
			return res, rec
		}

		if apiErr.status == http.StatusUnauthorized || apiErr.invalidToken {
			var probe resourceSummaryDTO
			if _, probeErr := callWorkBuddyAPI(ctx, rec, callbackID, call, http.MethodPost, resourceSummaryPath, []byte("{}"), &probe); probeErr == nil {
				res.Outcome = "ineligible"
				res.Message = "账号凭证有效，但该账号签到受限于官方客户端环境"
				res.PerformedAt = time.Now().UTC()
				return res, rec
			}
			if refreshed, rErr := s.refreshAndSaveRecord(ctx, callbackID, call, rec); rErr == nil {
				rec = refreshed
				continue
			}
			res.Outcome = "failed"
			res.Message = "凭证已失效，请重新登录"
			res.PerformedAt = time.Now().UTC()
			return res, rec
		}

		transient := apiErr.status >= 500 || apiErr.status == http.StatusTooManyRequests || apiErr.code == 10000
		if transient && attempt+1 < maxAttempts {
			if sleepCtx(ctx, checkinRetryDelay(attempt)) != nil {
				res.Outcome = "failed"
				res.Message = "签到请求已取消"
				res.PerformedAt = time.Now().UTC()
				return res, rec
			}
			continue
		}

		res.Outcome = "failed"
		res.Message = apiErr.Error()
		res.PerformedAt = time.Now().UTC()
		return res, rec
	}

	res.Outcome = "failed"
	res.Message = "签到重试次数已耗尽"
	res.PerformedAt = time.Now().UTC()
	return res, rec
}

// RunAllDailyActions executes daily check-in across enabled WorkBuddy credentials.
// siteFilter limits execution to one site ("workbuddy" or "workbuddy-ai"); empty means all.
func (s *Service) RunAllDailyActions(ctx context.Context, callbackID string, call func(string, []byte) ([]byte, error), siteFilter string) ([]DailyActionResult, error) {
	return s.RunAllDailyActionsWithGrowth(ctx, callbackID, call, siteFilter, false)
}

func (s *Service) RunAllDailyActionsWithGrowth(ctx context.Context, callbackID string, call func(string, []byte) ([]byte, error), siteFilter string, includeGrowth bool) ([]DailyActionResult, error) {
	if siteFilter != "" {
		if _, ok := selectSite(siteFilter); !ok {
			return nil, failure("invalid_request", "site must be workbuddy or workbuddy-ai", 400)
		}
	}
	call = s.bindHostCall(call)
	entries, err := hostAuthList(call)
	if err != nil {
		return nil, err
	}
	results := make([]DailyActionResult, 0, len(entries))
	for _, entry := range entries {
		if ctx.Err() != nil {
			return results, ctx.Err()
		}
		if entry.Disabled || entry.AuthIndex == "" {
			continue
		}
		rec, err := hostAuthGet(call, entry.AuthIndex)
		if err != nil {
			if siteFilter == "" {
				results = append(results, dailyActionLoadFailure(entry, err))
			}
			continue
		}
		if siteFilter != "" && rec.Site.id != siteFilter {
			continue
		}
		rec, err = s.ensureFreshCredential(ctx, callbackID, call, rec)
		if err != nil {
			results = append(results, dailyActionLoadFailure(entry, err))
			continue
		}
		results = append(results, s.runAccountCheckinRecordWithGrowth(ctx, callbackID, call, rec, includeGrowth))
	}
	return results, nil
}

func dailyActionLoadFailure(entry hostAuthEntry, err error) DailyActionResult {
	return DailyActionResult{
		AuthIndex:   entry.AuthIndex,
		AuthID:      entry.ID,
		Label:       entry.Label,
		Outcome:     "failed",
		Message:     err.Error(),
		PerformedAt: time.Now().UTC(),
	}
}

type scheduledSubmissionKey struct{}

type scheduledSubmission struct {
	before    func() error
	startedAt time.Time
	uncertain bool
}

func dailySubmissionRejected(path string, err error) bool {
	apiErr, ok := err.(*apiCallError)
	if !ok || apiErr.unreadable {
		return false
	}
	if apiErr.invalidToken || apiErr.status == http.StatusUnauthorized {
		return true
	}
	if path != dailyCheckinPath || apiErr.status >= 500 {
		return false
	}
	switch apiErr.code {
	case 1001, 10001, 1002, 1003:
		return true
	}
	return false
}

func applySiteAPIHeaders(headers map[string][]string, siteID, path string) {
	if siteID != "workbuddy-ai" {
		return
	}
	switch path {
	case checkinStatusPath, dailyCheckinPath, intlCheckinStatusAltPath, intlDailyCheckinAltPath:
		headers["User-Agent"] = []string{workbuddyAICheckinUserAgent()}
	case resourceSummaryPath, resourcePaidPackagesPath, resourceFreePackagesPath:
		headers["Accept-Language"] = []string{"en"}
	}
}

func (s *Service) callWorkBuddyAPIWithDevice(ctx context.Context, rec hostAuthRecord, callbackID string, call func(string, []byte) ([]byte, error), method, path string, body []byte, target any) (json.RawMessage, error) {
	var extra map[string][]string
	if tok := s.resolveDeviceTokenForSite(rec.Site.id, rec.Stored.UID); tok != "" {
		extra = map[string][]string{"X-Device-Token": {tok}}
	}
	return callWorkBuddyAPIWithHeaders(ctx, rec, callbackID, call, method, path, body, extra, target)
}

func callWorkBuddyAPI(ctx context.Context, rec hostAuthRecord, callbackID string, call func(string, []byte) ([]byte, error), method, path string, body []byte, target any) (_ json.RawMessage, resultErr error) {
	return callWorkBuddyAPIWithHeaders(ctx, rec, callbackID, call, method, path, body, nil, target)
}

func callWorkBuddyAPIWithHeaders(ctx context.Context, rec hostAuthRecord, callbackID string, call func(string, []byte) ([]byte, error), method, path string, body []byte, extraHeaders map[string][]string, target any) (_ json.RawMessage, resultErr error) {
	if ctx.Err() != nil {
		return nil, failure("request_cancelled", "WorkBuddy request was cancelled", 408)
	}
	if call == nil {
		return nil, failure("host_unavailable", "host HTTP callback is unavailable", 503)
	}
	headers, err := rec.Auth.RequestHeaders()
	if err != nil {
		return nil, err
	}
	headers["Accept"] = []string{"application/json"}
	if method != http.MethodGet {
		headers["Content-Type"] = []string{"application/json"}
	}
	for k, v := range extraHeaders {
		headers[k] = v
	}
	applySiteAPIHeaders(headers, rec.Site.id, path)
	rawReq, err := json.Marshal(hostRequest{
		Method:         method,
		URL:            rec.Site.endpoint + path,
		Headers:        headers,
		Body:           body,
		HostCallbackID: callbackID,
	})
	if err != nil {
		return nil, failure("internal_error", "cannot encode host HTTP request", 500)
	}
	var submit *scheduledSubmission
	if path == dailyCheckinPath {
		submit, _ = ctx.Value(scheduledSubmissionKey{}).(*scheduledSubmission)
	}
	if submit != nil {
		if err := submit.before(); err != nil {
			return nil, err
		}
		submit.startedAt = time.Now()
		defer func() {
			if resultErr != nil && !dailySubmissionRejected(path, resultErr) {
				submit.uncertain = true
				// Do not expose this as a retryable API error to the existing
				// daily action flow. The host may have sent the mutation.
				resultErr = fmt.Errorf("scheduled daily submission outcome unknown: %w", resultErr)
			}
		}()
	}
	reply, err := call("host.http.do", rawReq)
	// Cancellation stops future requests, but must not erase an explicit
	// response to a scheduled mutation the host already sent.
	if submit == nil && ctx.Err() != nil {
		return nil, failure("request_cancelled", "WorkBuddy request was cancelled", 408)
	}
	if err != nil {
		return nil, failure("host_http_failed", "host HTTP request failed", 502)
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
		return nil, failure("host_http_failed", "host returned an invalid HTTP response", 502)
	}

	status := envelope.Result.StatusCode
	rawBody := bytes.TrimSpace(envelope.Result.Body)
	if age := strings.TrimSpace(chatHeader(envelope.Result.Headers, "Age")); age != "" && age != "0" {
		return nil, &apiCallError{
			status:     http.StatusBadGateway,
			unreadable: true,
			message:    "WorkBuddy returned a cached API response",
		}
	}
	if isAuthGatewayUnavailable(status, envelope.Result.Headers, rawBody) {
		return nil, &apiCallError{
			status:             status,
			unreadable:         true,
			gatewayUnavailable: true,
			message:            fmt.Sprintf("auth gateway unavailable (%d)", status),
		}
	}
	if status == http.StatusRequestTimeout || status == http.StatusNotFound || status == http.StatusMethodNotAllowed || (status >= 300 && status < 400) {
		return nil, &apiCallError{
			status:     status,
			message:    fmt.Sprintf("WorkBuddy upstream HTTP %d", status),
			retryAfter: safeRetryAfter(chatHeader(envelope.Result.Headers, "Retry-After")),
		}
	}
	if status != http.StatusTooManyRequests {
		if throttled, tCode, retryAfter := detectRefreshThrottle(status, envelope.Result.Headers, rawBody); throttled {
			return nil, &apiCallError{
				status:     http.StatusTooManyRequests,
				code:       tCode,
				message:    fmt.Sprintf("WorkBuddy upstream rate limited (%d)", status),
				retryAfter: retryAfter,
			}
		}
	}
	authReason := authenticationReason(status, envelope.Result.Headers, rawBody)
	if status == http.StatusUnauthorized || authReason != "" {
		return nil, &apiCallError{
			status:       status,
			invalidToken: authReason == "invalid_token" || status == http.StatusUnauthorized,
			message:      fmt.Sprintf("authentication rejected (%d)", status),
		}
	}
	if status >= 500 || status == http.StatusRequestTimeout || status == http.StatusTooManyRequests {
		errObj := &apiCallError{
			status:     status,
			message:    fmt.Sprintf("WorkBuddy upstream HTTP %d", status),
			retryAfter: safeRetryAfter(chatHeader(envelope.Result.Headers, "Retry-After")),
		}
		var env429 struct {
			Code    json.RawMessage `json:"code"`
			Message string          `json:"message"`
			Msg     string          `json:"msg"`
		}
		if len(rawBody) > 0 && json.Unmarshal(rawBody, &env429) == nil {
			if len(env429.Code) != 0 && string(env429.Code) != "null" {
				if parsed, err := strconv.Atoi(strings.Trim(string(env429.Code), `"`)); err == nil {
					errObj.code = parsed
				}
			}
			if m := strings.TrimSpace(env429.Message); m != "" {
				errObj.message = m
			} else if m := strings.TrimSpace(env429.Msg); m != "" {
				errObj.message = m
			}
			if errObj.code == 11140 {
				errObj.restricted = true
			}
		}
		return nil, errObj
	}
	if len(rawBody) == 0 {
		if status < 200 || status >= 300 {
			return nil, &apiCallError{status: status, message: fmt.Sprintf("WorkBuddy upstream HTTP %d (empty body)", status)}
		}
		return nil, nil
	}
	if status >= 200 && status < 300 && bytes.Equal(rawBody, []byte("null")) {
		return rawBody, nil
	}

	var wrapped struct {
		Code    json.RawMessage `json:"code"`
		Message string          `json:"message"`
		Msg     string          `json:"msg"`
		Data    json.RawMessage `json:"data"`
	}
	if json.Unmarshal(rawBody, &wrapped) != nil {
		if status < 200 || status >= 300 {
			return nil, &apiCallError{status: status, unreadable: true, message: fmt.Sprintf("WorkBuddy upstream HTTP %d", status)}
		}
		return nil, &apiCallError{status: status, unreadable: true, message: "WorkBuddy returned non-JSON response"}
	}

	code := 0
	if len(wrapped.Code) != 0 && string(wrapped.Code) != "null" {
		val := strings.Trim(string(wrapped.Code), `"`)
		parsed, err := strconv.Atoi(val)
		if err != nil {
			return nil, &apiCallError{status: status, unreadable: true, message: "WorkBuddy returned non-numeric response code"}
		}
		code = parsed
	}
	msg := strings.TrimSpace(wrapped.Message)
	if msg == "" {
		msg = strings.TrimSpace(wrapped.Msg)
	}
	if status < 200 || status >= 300 || code != 0 {
		return nil, &apiCallError{status: status, code: code, message: msg, restricted: code == 11140}
	}

	payload := rawBody
	trimmedData := bytes.TrimSpace(wrapped.Data)
	if len(trimmedData) > 0 && !bytes.Equal(trimmedData, []byte("null")) {
		payload = trimmedData
	}
	if target != nil && len(payload) > 0 {
		if err := json.Unmarshal(payload, target); err != nil {
			return nil, &apiCallError{status: status, unreadable: true, message: fmt.Sprintf("decode WorkBuddy payload: %v", err)}
		}
	}
	return payload, nil
}

func isAPIUnauthorized(err error) bool {
	apiErr, ok := err.(*apiCallError)
	return ok && !apiErr.gatewayUnavailable && !apiErr.unreadable && (apiErr.status == http.StatusUnauthorized || apiErr.invalidToken)
}

func toPublicError(err error) error {
	if e, ok := err.(*Error); ok {
		return e
	}
	if apiErr, ok := err.(*apiCallError); ok {
		if apiErr.gatewayUnavailable {
			return failure("auth_gateway_unavailable", "WorkBuddy authentication gateway is temporarily unavailable", http.StatusServiceUnavailable)
		}
		status := apiErr.status
		if status == 0 || (status >= 200 && status < 300) {
			status = 502
		}
		out := failure("upstream_error", apiErr.Error(), status)
		if apiErr.retryAfter != "" {
			out.RetryAfter = apiErr.retryAfter
		}
		return out
	}
	return failure("upstream_error", err.Error(), 502)
}

func parseBeijingTime(value string) (time.Time, bool) {
	v := strings.TrimSpace(value)
	if v == "" {
		return time.Time{}, false
	}
	if t, err := time.ParseInLocation("2006-01-02 15:04:05", v, beijingLocation); err == nil {
		return t, true
	}
	if t, err := time.Parse(time.RFC3339, v); err == nil {
		return t, true
	}
	return time.Time{}, false
}

func parseFlexInt(raw json.RawMessage) int {
	trimmed := strings.Trim(strings.TrimSpace(string(raw)), `"`)
	if trimmed == "" || trimmed == "null" {
		return 0
	}
	n, err := strconv.Atoi(trimmed)
	if err != nil {
		return 0
	}
	return n
}

var minValidPackageTime = time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)

func parseFlexiblePackageTime(raw json.RawMessage) (time.Time, bool) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return time.Time{}, false
	}
	unquoted := strings.Trim(trimmed, `"`)
	if unquoted == "" || unquoted == "0" || unquoted == "null" {
		return time.Time{}, false
	}
	if num, err := strconv.ParseInt(unquoted, 10, 64); err == nil {
		if num <= 0 {
			return time.Time{}, false
		}
		var t time.Time
		if num >= 1e12 {
			t = time.UnixMilli(num)
		} else {
			t = time.Unix(num, 0)
		}
		if t.Before(minValidPackageTime) {
			return time.Time{}, false
		}
		return t, true
	}
	if t, ok := parseBeijingTime(unquoted); ok && !t.Before(minValidPackageTime) {
		return t, true
	}
	return time.Time{}, false
}

func packageEndTime(p resourcePackageDTO) time.Time {
	resourceEnd, hasResource := parseFlexiblePackageTime(p.DeductionEndTime)
	if !hasResource {
		resourceEnd, hasResource = parseFlexiblePackageTime(p.ExpiredTime)
	}
	cycleEnd, hasCycle := parseFlexiblePackageTime(p.CycleEndTime)
	switch {
	case hasResource && hasCycle:
		if cycleEnd.Before(resourceEnd) {
			return cycleEnd
		}
		return resourceEnd
	case hasCycle:
		return cycleEnd
	case hasResource:
		return resourceEnd
	default:
		return time.Time{}
	}
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func nonEmptyOr(val, fallback string) string {
	if strings.TrimSpace(val) != "" {
		return val
	}
	return fallback
}

func checkinRetryDelay(attempt int) time.Duration {
	base := 2 * time.Second
	if testing.Testing() {
		base = 10 * time.Millisecond
	}
	delay := base << min(max(attempt, 0), 3)
	maxJitter := int64(base / 2)
	if maxJitter > 0 {
		if n, err := rand.Int(rand.Reader, big.NewInt(maxJitter+1)); err == nil {
			delay += time.Duration(n.Int64())
		}
	}
	return delay
}

func buildExpiryBucketsFromPackages(packages []QuotaPackageInfo, now time.Time) []ExpiryDayBucket {
	type agg struct {
		date      string
		earliest  time.Time
		remaining float64
	}
	byDate := make(map[string]*agg)
	for _, p := range packages {
		if p.IsSlice || p.Remaining <= 0 || p.ExpiresAt == "" || p.Code == dailyPackageCode {
			continue
		}
		exp, ok := parseBeijingTime(p.ExpiresAt)
		if !ok || !exp.After(now) {
			continue
		}
		dateStr := exp.In(beijingLocation).Format(time.DateOnly)
		a := byDate[dateStr]
		if a == nil {
			a = &agg{date: dateStr, earliest: exp}
			byDate[dateStr] = a
		} else if exp.Before(a.earliest) {
			a.earliest = exp
		}
		a.remaining += p.Remaining
	}
	if len(byDate) == 0 {
		return nil
	}
	buckets := make([]ExpiryDayBucket, 0, len(byDate))
	for _, a := range byDate {
		buckets = append(buckets, ExpiryDayBucket{
			Date:      a.date,
			ExpiresAt: a.earliest.UTC().Format(time.RFC3339),
			Remaining: a.remaining,
		})
	}
	// Sort chronologically by date.
	for i := 0; i < len(buckets); i++ {
		for j := i + 1; j < len(buckets); j++ {
			if buckets[j].Date < buckets[i].Date {
				buckets[i], buckets[j] = buckets[j], buckets[i]
			}
		}
	}
	return recomputeExpiryBucketDemand(buckets, now)
}

func recomputeExpiryBucketDemand(buckets []ExpiryDayBucket, now time.Time) []ExpiryDayBucket {
	if len(buckets) == 0 {
		return nil
	}
	todayCST := now.In(beijingLocation)
	todayStart := time.Date(todayCST.Year(), todayCST.Month(), todayCST.Day(), 0, 0, 0, 0, beijingLocation)
	for i := range buckets {
		expDay, err := time.ParseInLocation(time.DateOnly, buckets[i].Date, beijingLocation)
		if err != nil {
			continue
		}
		daysLeft := max(1, int(expDay.Sub(todayStart)/(24*time.Hour))+1)
		buckets[i].DailyDemand = math.Ceil(buckets[i].Remaining / float64(daysLeft))
	}
	return buckets
}

func summarizeExpiryBuckets(buckets []ExpiryDayBucket, now time.Time) (soonestAt string, soonestAmt, sevenDayTotal float64) {
	if len(buckets) == 0 {
		return "", 0, 0
	}
	todayCST := now.In(beijingLocation)
	cutoff := time.Date(todayCST.Year(), todayCST.Month(), todayCST.Day(), 0, 0, 0, 0, beijingLocation).AddDate(0, 0, 7)
	var earliest time.Time
	for _, b := range buckets {
		if b.Remaining <= 0 {
			continue
		}
		exp, ok := parseBeijingTime(b.ExpiresAt)
		if !ok || !exp.After(now) {
			continue
		}
		if earliest.IsZero() || exp.Before(earliest) {
			earliest = exp
			soonestAt = exp.UTC().Format(time.RFC3339)
			soonestAmt = b.Remaining
		}
		if !exp.After(cutoff) {
			sevenDayTotal += b.Remaining
		}
	}
	return soonestAt, soonestAmt, sevenDayTotal
}

func pruneExpiredQuotaSnapshot(q QuotaSnapshot, now time.Time) QuotaSnapshot {
	if len(q.Packages) > 0 {
		kept := make([]QuotaPackageInfo, 0, len(q.Packages))
		for _, p := range q.Packages {
			if p.ExpiresAt != "" {
				if t, ok := parseBeijingTime(p.ExpiresAt); ok && !t.After(now) {
					continue
				}
			}
			kept = append(kept, p)
		}
		q.Packages = kept
	}
	if len(q.ExpiryBuckets) > 0 {
		kept := make([]ExpiryDayBucket, 0, len(q.ExpiryBuckets))
		for _, b := range q.ExpiryBuckets {
			if b.Remaining <= 0 {
				continue
			}
			if b.ExpiresAt != "" {
				if t, ok := parseBeijingTime(b.ExpiresAt); ok && !t.After(now) {
					continue
				}
			}
			kept = append(kept, b)
		}
		q.ExpiryBuckets = recomputeExpiryBucketDemand(kept, now)
		q.ExpiringAt, q.ExpiringAmt, q.Expiring7dTotal = summarizeExpiryBuckets(q.ExpiryBuckets, now)
	}
	return q
}
