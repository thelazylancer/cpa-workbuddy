package workbuddy

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
)

const (
	growthBuddyTravelStatusPath = "/v2/activity/growth/buddy/travel/status"
	growthBuddyTravelClaimPath  = "/v2/activity/growth/buddy/travel/claim"
	growthBuddyTravelConfigPath = "/v2/activity/growth/buddy/travel/config"
	growthBuddyTravelDepartPath = "/v2/activity/growth/buddy/travel/depart"
	growthCheckGiftPath         = "/billing/meter/check-gift-claimed"
	growthClaimGiftPath         = "/billing/meter/claim-gift"
	growthCompStatusPath        = "/billing/meter/compensation-status"
	growthCompClaimPath         = "/billing/meter/claim-compensation"
	growthTasksListPath         = "/v2/activity/growth/tasks"
	growthTasksAcceptPath       = "/v2/activity/growth/tasks/accept"
	growthTasksBatchAcceptLimit = 20
)

// runSafeGrowthTasks executes the safe, personal-only, read/claim-only Growth
// Center sequence in load-bearing order:
//  1. Claim arrived Buddy travel reward first (avoid overwriting unclaimed gifts)
//  2. One-time newbie gift
//  3. CN-only compensation (no /v2 prefix)
//  4. Accept & claim already-completed growth tasks (no synthetic report spam)
//  5. Depart Buddy travel if idle
//
// Immediately halts on 11140 (restriction) or 401 (unauthorized).
func (s *Service) runSafeGrowthTasks(ctx context.Context, callbackID string, call func(string, []byte) ([]byte, error), rec hostAuthRecord) string {
	if rec.Stored.EnterpriseID != "" {
		return "企业账号跳过成长中心"
	}
	var notes []string
	aborted := func(err error) bool {
		if err == nil {
			return false
		}
		if apiErr, ok := err.(*apiCallError); ok {
			if apiErr.code == 11140 || apiErr.restricted {
				s.noteSiteRestriction(rec.Site.id, rec.Auth.ID, call, callbackID)
				notes = append(notes, "遇到 11140 风控，已立即终止成长任务")
				return true
			}
			if apiErr.status == http.StatusUnauthorized || apiErr.invalidToken {
				notes = append(notes, "凭证失效，已终止成长任务")
				return true
			}
		}
		return false
	}

	// 1. Buddy travel claim FIRST.
	travelState := ""
	var travelStatus struct {
		State    string `json:"state"`
		RecordID string `json:"record_id"`
	}
	if _, err := callWorkBuddyAPI(ctx, rec, callbackID, call, http.MethodGet, growthBuddyTravelStatusPath, nil, &travelStatus); err == nil {
		travelState = strings.ToLower(strings.TrimSpace(travelStatus.State))
		if travelState == "arrived" && strings.TrimSpace(travelStatus.RecordID) != "" {
			body, _ := json.Marshal(map[string]string{"record_id": travelStatus.RecordID})
			if _, claimErr := callWorkBuddyAPI(ctx, rec, callbackID, call, http.MethodPost, growthBuddyTravelClaimPath, body, nil); claimErr == nil {
				notes = append(notes, "已领取Buddy旅行奖励")
				travelState = "idle"
			} else if aborted(claimErr) {
				return strings.Join(notes, "；")
			}
		}
	} else if aborted(err) {
		return strings.Join(notes, "；")
	}

	// 2. One-time newbie gift.
	var giftStatus struct {
		Claimed   bool `json:"claimed"`
		Available bool `json:"available"`
		CanClaim  bool `json:"can_claim"`
	}
	if _, err := callWorkBuddyAPI(ctx, rec, callbackID, call, http.MethodPost, growthCheckGiftPath, []byte("{}"), &giftStatus); err == nil {
		if !giftStatus.Claimed && (giftStatus.Available || giftStatus.CanClaim) {
			if _, claimErr := callWorkBuddyAPI(ctx, rec, callbackID, call, http.MethodPost, growthClaimGiftPath, []byte("{}"), nil); claimErr == nil {
				notes = append(notes, "已领取新手礼包")
			} else if aborted(claimErr) {
				return strings.Join(notes, "；")
			}
		}
	} else if aborted(err) {
		return strings.Join(notes, "；")
	}

	// 3. CN-only compensation (no /v2 prefix).
	if rec.Site.id == "workbuddy" {
		var compStatus struct {
			Claimed   bool `json:"claimed"`
			Eligible  bool `json:"eligible"`
			Available bool `json:"available"`
			CanClaim  bool `json:"can_claim"`
		}
		if _, err := callWorkBuddyAPI(ctx, rec, callbackID, call, http.MethodPost, growthCompStatusPath, []byte("{}"), &compStatus); err == nil {
			if !compStatus.Claimed && (compStatus.Eligible || compStatus.Available || compStatus.CanClaim) {
				if _, claimErr := callWorkBuddyAPI(ctx, rec, callbackID, call, http.MethodPost, growthCompClaimPath, []byte("{}"), nil); claimErr == nil {
					notes = append(notes, "已领取CN补偿积分")
				} else if aborted(claimErr) {
					return strings.Join(notes, "；")
				}
			}
		} else if aborted(err) {
			return strings.Join(notes, "；")
		}
	}

	// 4. Growth tasks: accept unaccepted (batch <= 20) & claim completed tasks only.
	var taskPayload struct {
		Tasks []struct {
			TaskCode     string `json:"task_code"`
			Code         string `json:"code"`
			AcceptStatus string `json:"accept_status"`
			Status       string `json:"status"`
			Current      int    `json:"current"`
			Target       int    `json:"target"`
			Claimed      bool   `json:"claimed"`
		} `json:"tasks"`
	}
	if _, err := callWorkBuddyAPI(ctx, rec, callbackID, call, http.MethodGet, growthTasksListPath, nil, &taskPayload); err == nil {
		var toAccept []string
		claimed := 0
		for _, t := range taskPayload.Tasks {
			code := strings.TrimSpace(t.TaskCode)
			if code == "" {
				code = strings.TrimSpace(t.Code)
			}
			if code == "" || t.Claimed || strings.EqualFold(t.Status, "claimed") || strings.EqualFold(t.AcceptStatus, "completed") {
				continue
			}
			if strings.EqualFold(t.AcceptStatus, "unaccepted") && len(toAccept) < growthTasksBatchAcceptLimit {
				toAccept = append(toAccept, code)
				continue
			}
			if t.Target > 0 && t.Current >= t.Target {
				claimPath := "/v2/activity/growth/tasks/" + code + "/claim"
				if _, claimErr := callWorkBuddyAPI(ctx, rec, callbackID, call, http.MethodPost, claimPath, []byte("{}"), nil); claimErr == nil {
					claimed++
				} else if aborted(claimErr) {
					if claimed > 0 {
						notes = append(notes, fmt.Sprintf("已领取 %d 个成长任务", claimed))
					}
					return strings.Join(notes, "；")
				}
			}
		}
		if len(toAccept) > 0 {
			body, _ := json.Marshal(map[string][]string{"task_codes": toAccept})
			if _, accErr := callWorkBuddyAPI(ctx, rec, callbackID, call, http.MethodPost, growthTasksAcceptPath, body, nil); accErr == nil {
				notes = append(notes, fmt.Sprintf("已接取 %d 个成长任务", len(toAccept)))
			} else if aborted(accErr) {
				return strings.Join(notes, "；")
			}
		}
		if claimed > 0 {
			notes = append(notes, fmt.Sprintf("已领取 %d 个成长任务", claimed))
		}
	} else if aborted(err) {
		return strings.Join(notes, "；")
	}

	// 5. Buddy travel depart LAST (only when idle).
	if travelState == "idle" {
		var cfg struct {
			Locations []struct {
				ID string `json:"id"`
			} `json:"locations"`
		}
		if _, err := callWorkBuddyAPI(ctx, rec, callbackID, call, http.MethodGet, growthBuddyTravelConfigPath, nil, &cfg); err == nil && len(cfg.Locations) > 0 && strings.TrimSpace(cfg.Locations[0].ID) != "" {
			body, _ := json.Marshal(map[string]string{"location_id": cfg.Locations[0].ID})
			if _, depErr := callWorkBuddyAPI(ctx, rec, callbackID, call, http.MethodPost, growthBuddyTravelDepartPath, body, nil); depErr == nil {
				notes = append(notes, "已派出Buddy旅行")
			} else if aborted(depErr) {
				return strings.Join(notes, "；")
			}
		} else if aborted(err) {
			return strings.Join(notes, "；")
		}
	}

	if len(notes) == 0 {
		return "暂无待领取成长奖励"
	}
	return strings.Join(notes, "；")
}
