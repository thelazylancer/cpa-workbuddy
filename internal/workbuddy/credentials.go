package workbuddy

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"maps"
	"path/filepath"
	"runtime"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const credentialVersion = 1

// AuthData mirrors CPA sdk/pluginapi.AuthData without a dependency on its host
// implementation. StorageJSON is a JSON byte slice, hence base64 on the wire.
type AuthData struct {
	Provider         string
	ID               string
	FileName         string
	Label            string
	Prefix           string
	ProxyURL         string
	Disabled         bool
	StorageJSON      []byte
	Metadata         map[string]any
	Attributes       map[string]string
	NextRefreshAfter time.Time
}

type ParseResponse struct {
	Handled bool
	Auth    AuthData
	Auths   []AuthData
}

type tokenData struct {
	AccessToken      string `json:"accessToken"`
	RefreshToken     string `json:"refreshToken"`
	Domain           string `json:"domain"`
	TokenType        string `json:"tokenType"`
	ExpiresAt        int64  `json:"expiresAt"`
	ExpiresIn        int64  `json:"expiresIn"`
	RefreshExpiresAt int64  `json:"refreshExpiresAt"`
	RefreshExpiresIn int64  `json:"refreshExpiresIn"`
}

func (t tokenData) empty() bool { return t == (tokenData{}) }

func safeValue(value string) bool {
	return !strings.ContainsAny(value, "\r\n\x00")
}

func safeDomainValue(value string) bool {
	if value == "" {
		return true
	}
	return safeValue(value) && !strings.ContainsAny(value, ":/@\\?#")
}

func jwtExpiryMilli(token string) int64 {
	parts := strings.Split(token, ".")
	if len(parts) < 2 {
		return 0
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return 0
	}
	var claims struct {
		Exp float64 `json:"exp"`
	}
	if json.Unmarshal(payload, &claims) != nil || claims.Exp <= 0 {
		return 0
	}
	// Accept seconds (normal JWT) or milliseconds.
	if claims.Exp > 1e12 {
		return int64(claims.Exp)
	}
	return int64(claims.Exp * 1000)
}

// jwtUID extracts the user identifier claim from an access token JWT without
// verifying its signature (used for post-refresh identity consistency checks).
func jwtUID(token string) string {
	parts := strings.Split(token, ".")
	if len(parts) < 2 {
		return ""
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return ""
	}
	var claims map[string]json.RawMessage
	if json.Unmarshal(payload, &claims) != nil || claims == nil {
		return ""
	}
	for _, key := range [...]string{"uid", "user_id", "userId"} {
		raw := claims[key]
		if len(raw) == 0 {
			continue
		}
		var s string
		if json.Unmarshal(raw, &s) == nil {
			if trimmed := strings.TrimSpace(s); trimmed != "" {
				return trimmed
			}
			continue
		}
		var num json.Number
		if json.Unmarshal(raw, &num) == nil {
			if trimmed := strings.TrimSpace(num.String()); trimmed != "" && trimmed != "0" {
				return trimmed
			}
		}
	}
	return ""
}

func requestDomain(chosen site, domain string) string {
	if domain != "" {
		return domain
	}
	return strings.TrimPrefix(chosen.endpoint, "https://")
}

func (t tokenData) valid() bool {
	hasExpiry := t.ExpiresAt > 0 || (t.ExpiresIn > 0 && t.ExpiresIn <= int64((100*365*24*time.Hour)/time.Second)) || jwtExpiryMilli(t.AccessToken) > 0
	return strings.TrimSpace(t.AccessToken) != "" && safeValue(t.AccessToken) && safeValue(t.RefreshToken) && safeDomainValue(t.Domain) && safeValue(t.TokenType) &&
		hasExpiry &&
		t.RefreshExpiresAt >= 0 && t.RefreshExpiresIn >= 0 && t.RefreshExpiresIn <= int64((100*365*24*time.Hour)/time.Second)
}

func (t *tokenData) resolveExpiry(now time.Time) {
	if t.ExpiresAt <= 0 {
		if t.ExpiresIn > 0 {
			t.ExpiresAt = now.Add(time.Duration(t.ExpiresIn) * time.Second).UnixMilli()
		} else if exp := jwtExpiryMilli(t.AccessToken); exp > 0 {
			t.ExpiresAt = exp
		}
	}
	if t.RefreshExpiresAt <= 0 {
		if t.RefreshExpiresIn > 0 {
			t.RefreshExpiresAt = now.Add(time.Duration(t.RefreshExpiresIn) * time.Second).UnixMilli()
		} else if exp := jwtExpiryMilli(t.RefreshToken); exp > 0 {
			t.RefreshExpiresAt = exp
		}
	}
}

type account struct {
	UID            string `json:"uid"`
	Nickname       string `json:"nickname"`
	PhoneNumber    string `json:"phoneNumber"`
	Type           string `json:"type"`
	EnterpriseID   string `json:"enterpriseId"`
	EnterpriseName string `json:"enterpriseName"`
	LastLogin      bool   `json:"lastLogin"`
}

func (a account) empty() bool { return a == (account{}) }

type enterpriseAccount struct {
	id   string
	name string
}

func enterprise(ctx context.Context, chosen site, callbackID string, call func(string, []byte) ([]byte, error), token *tokenData, who account) (enterpriseAccount, error) {
	own := strings.TrimSpace(who.EnterpriseID)
	kind := strings.ToLower(strings.TrimSpace(who.Type))
	if own == "" && (kind == "" || kind == "personal") {
		return enterpriseAccount{}, nil
	}
	name := strings.TrimSpace(who.EnterpriseName)
	if own != "" && name != "" {
		return enterpriseAccount{id: own, name: name}, nil
	}
	var list struct {
		Accounts []account `json:"accounts"`
	}
	err := request(ctx, chosen, callbackID, call, "GET", "/v2/plugin/accounts", map[string][]string{
		"Authorization": {"Bearer " + token.AccessToken},
		"X-Domain":      {requestDomain(chosen, token.Domain)},
	}, nil, &list)
	if err != nil {
		// The login account's explicit enterprise ID is authoritative. A
		// missing display name does not change the chosen scope.
		if own != "" && ctx.Err() == nil {
			return enterpriseAccount{id: own}, nil
		}
		return enterpriseAccount{}, err
	}
	var mine, same, last []account
	for _, candidate := range list.Accounts {
		if candidate.UID != who.UID || strings.TrimSpace(candidate.EnterpriseID) == "" {
			continue
		}
		if own != "" && strings.TrimSpace(candidate.EnterpriseID) == own {
			return enterpriseAccount{id: own, name: strings.TrimSpace(candidate.EnterpriseName)}, nil
		}
		mine = append(mine, candidate)
		if strings.ToLower(strings.TrimSpace(candidate.Type)) == kind {
			same = append(same, candidate)
		}
		if candidate.LastLogin {
			last = append(last, candidate)
		}
	}
	if own != "" {
		return enterpriseAccount{id: own}, nil
	}
	var picked account
	switch {
	case len(same) == 1:
		picked = same[0]
	case len(last) == 1:
		picked = last[0]
	case len(mine) == 1:
		picked = mine[0]
	default:
		return enterpriseAccount{}, failure("ambiguous_enterprise", "WorkBuddy did not identify the selected enterprise account", 502)
	}
	return enterpriseAccount{id: strings.TrimSpace(picked.EnterpriseID), name: strings.TrimSpace(picked.EnterpriseName)}, nil
}

// The host overwrites type with the provider during persistence. A separate
// credential_type marker distinguishes our versioned browser credentials from
// API keys and desktop files, including files that happen to contain a token.
type credential struct {
	Provider              string         `json:"provider"`
	Type                  string         `json:"type"`
	CredentialType        string         `json:"credential_type"`
	Version               int            `json:"version"`
	Site                  string         `json:"site"`
	UID                   string         `json:"uid"`
	EnterpriseID          string         `json:"enterprise_id"`
	DisplayName           string         `json:"display_name"`
	FileName              string         `json:"file_name,omitempty"`
	AccessToken           string         `json:"access_token"`
	RefreshToken          string         `json:"refresh_token"`
	Domain                string         `json:"domain"`
	TokenType             string         `json:"token_type"`
	ExpiresAt             time.Time      `json:"expires_at"`
	RefreshExpiresAt      *time.Time     `json:"refresh_expires_at"`
	ModelSnapshot         *modelSnapshot `json:"model_snapshot"`
	ModelDiscoveryFailure string         `json:"model_discovery_failure"`
	Generation            string         `json:"credential_generation"`
	DeviceID              string         `json:"device_id,omitempty"`
}

func makeAuth(chosen site, token tokenData, who account, ent enterpriseAccount) (AuthData, error) {
	return makeAuthWithDeviceID(chosen, token, who, ent, "")
}

func makeAuthWithDeviceID(chosen site, token tokenData, who account, ent enterpriseAccount, deviceID string) (AuthData, error) {
	person := who.Nickname
	if person == "" {
		person = who.PhoneNumber
	}
	if person == "" {
		person = who.UID
	}
	if ent.id != "" {
		name := ent.name
		if name == "" {
			id := ent.id
			if len(id) > 6 {
				id = id[len(id)-6:]
			}
			name = "enterprise " + id
		}
		person += " · " + name
	}
	devID := strings.ToLower(strings.TrimSpace(deviceID))
	if devID == "" {
		devID = randomDeviceUUID()
	}
	stored := credential{
		Provider: provider, Type: provider, CredentialType: "browser", Version: credentialVersion,
		Site: chosen.id, UID: strings.TrimSpace(who.UID), EnterpriseID: ent.id,
		DisplayName: person, AccessToken: token.AccessToken, RefreshToken: token.RefreshToken,
		Domain: token.Domain, TokenType: token.TokenType, ExpiresAt: time.UnixMilli(token.ExpiresAt).UTC(),
		Generation: rand.Text(),
		DeviceID:   devID,
	}
	if token.RefreshExpiresAt > 0 {
		expires := time.UnixMilli(token.RefreshExpiresAt).UTC()
		stored.RefreshExpiresAt = &expires
	}
	return authFromCredential(stored, nil)
}

func credentialSite(stored credential) (site, error) {
	chosen, ok := selectSite(stored.Site)
	if !ok || strings.TrimSpace(stored.UID) == "" || stored.UID != strings.TrimSpace(stored.UID) ||
		strings.TrimSpace(stored.AccessToken) == "" || stored.ExpiresAt.IsZero() || stored.ExpiresAt.UnixMilli() <= 0 ||
		stored.EnterpriseID != strings.TrimSpace(stored.EnterpriseID) || !safeValue(stored.UID) || !safeValue(stored.EnterpriseID) ||
		!safeValue(stored.AccessToken) || !safeValue(stored.RefreshToken) || !safeValue(stored.Domain) || !safeValue(stored.TokenType) ||
		(stored.RefreshExpiresAt != nil && (stored.RefreshExpiresAt.IsZero() || stored.RefreshExpiresAt.UnixMilli() <= 0)) ||
		(stored.FileName != "" && !validCredentialFileName(stored.FileName)) {
		return site{}, failure("invalid_credentials", "invalid WorkBuddy browser credentials", 400)
	}
	return chosen, nil
}

func credentialIdentity(stored credential) (string, string, error) {
	scope := "personal"
	if stored.EnterpriseID != "" {
		scope = "enterprise:" + stored.EnterpriseID
	}
	identity, err := json.Marshal([3]string{stored.Site, stored.UID, scope})
	if err != nil {
		return "", "", failure("internal_error", "cannot encode browser account identity", 500)
	}
	digest := sha256.Sum256(identity)
	return "workbuddy-" + hex.EncodeToString(digest[:]), scope, nil
}

func validCredentialFileName(name string) bool {
	if !filepath.IsLocal(name) || filepath.Clean(name) != name || !strings.EqualFold(filepath.Ext(name), ".json") {
		return false
	}
	for _, char := range name {
		if unicode.IsControl(char) {
			return false
		}
	}
	return true
}

func readableCredentialFileName(label, id string) string {
	var name strings.Builder
	name.Grow(min(len(label), 80))
	for _, char := range label {
		if unicode.IsControl(char) || strings.ContainsRune(`<>:"/\|?*`, char) {
			char = '-'
		}
		if name.Len()+utf8.RuneLen(char) > 80 {
			break
		}
		name.WriteRune(char)
	}
	return strings.Trim(name.String(), " .") + "-" + id[len("workbuddy-"):len("workbuddy-")+16] + ".json"
}

func authFromCredential(stored credential, metadata map[string]any) (AuthData, error) {
	chosen, err := credentialSite(stored)
	if err != nil {
		return AuthData{}, err
	}
	id, scope, err := credentialIdentity(stored)
	if err != nil {
		return AuthData{}, err
	}
	label := chosen.name
	if stored.DisplayName != "" {
		label += " · " + stored.DisplayName
	}
	if stored.FileName == "" {
		stored.FileName = readableCredentialFileName(label, id)
	}
	raw, err := json.Marshal(stored)
	if err != nil {
		return AuthData{}, failure("invalid_credentials", "invalid WorkBuddy browser credential expiry", 400)
	}
	if metadata == nil {
		metadata = make(map[string]any)
	}
	delete(metadata, "credential_state")
	var own map[string]any
	if err := json.Unmarshal(raw, &own); err != nil {
		return AuthData{}, failure("internal_error", "cannot encode browser credentials", 500)
	}
	maps.Copy(metadata, own)
	metadata["refresh_interval_seconds"] = int64(refreshLead / time.Second)
	disabled, _ := metadata["disabled"].(bool)
	proxy, _ := metadata["proxy_url"].(string)
	return AuthData{
		Provider: provider, ID: id, FileName: stored.FileName, Label: label, ProxyURL: proxy, Disabled: disabled,
		StorageJSON: raw, Metadata: metadata,
		Attributes: map[string]string{"site": stored.Site, "uid": stored.UID, "scope": scope},
	}, nil
}

func preserveLoginFileName(auth AuthData, callbackID string, call func(string, []byte) ([]byte, error)) (AuthData, error) {
	request, err := json.Marshal(struct {
		CallbackID string `json:"host_callback_id"`
	}{callbackID})
	if err != nil {
		return AuthData{}, failure("internal_error", "cannot encode host authentication lookup", 500)
	}
	reply, err := call("host.auth.list", request)
	var envelope struct {
		OK     bool `json:"ok"`
		Result struct {
			Files json.RawMessage `json:"files"`
		} `json:"result"`
	}
	if err != nil || json.Unmarshal(reply, &envelope) != nil || !envelope.OK || len(envelope.Result.Files) == 0 {
		return AuthData{}, failure("host_auth_unavailable", "cannot read authentication metadata from the CPA host", 503)
	}
	var files []struct{ ID, AuthIndex, Name, Provider, Type string }
	if json.Unmarshal(envelope.Result.Files, &files) != nil {
		return AuthData{}, failure("invalid_host_auth", "CPA returned invalid authentication metadata", 502)
	}
	name := ""
	existingIndex := ""
	conflict := false
	for _, file := range files {
		if file.ID != auth.ID {
			if strings.EqualFold(file.Name, auth.FileName) {
				conflict = true
			}
			continue
		}
		if (file.Provider != provider && file.Type != provider) || !validCredentialFileName(file.Name) || (name != "" && name != file.Name) {
			return AuthData{}, failure("invalid_host_auth", "CPA returned an ambiguous WorkBuddy credential filename", 502)
		}
		name = file.Name
		existingIndex = file.AuthIndex
	}
	if name == "" && conflict {
		return AuthData{}, failure("credential_name_conflict", "CPA already owns the proposed credential filename", 409)
	}
	var stored credential
	if json.Unmarshal(auth.StorageJSON, &stored) != nil {
		return AuthData{}, failure("internal_error", "cannot read the login credential filename", 500)
	}
	changed := false
	if existingIndex != "" {
		if existingRec, gErr := hostAuthGet(call, existingIndex); gErr == nil && strings.TrimSpace(existingRec.Stored.DeviceID) != "" && stored.DeviceID != existingRec.Stored.DeviceID {
			stored.DeviceID = strings.ToLower(strings.TrimSpace(existingRec.Stored.DeviceID))
			auth.Metadata["device_id"] = stored.DeviceID
			changed = true
		}
	}
	if name != "" && name != auth.FileName {
		stored.FileName = name
		auth.FileName = name
		auth.Metadata["file_name"] = name
		changed = true
	}
	if !changed {
		return auth, nil
	}
	auth.StorageJSON, err = json.Marshal(stored)
	if err != nil {
		return AuthData{}, failure("internal_error", "cannot encode the canonical credential filename", 500)
	}
	return auth, nil
}

func parse(raw []byte) (any, error) {
	var req struct {
		Provider string
		RawJSON  []byte
		FileName string
		Path     string
	}
	if err := decode(raw, &req); err != nil {
		return nil, err
	}
	if req.Provider != provider {
		return ParseResponse{}, nil
	}
	stored, metadata, handled, err := credentialFromJSON(req.RawJSON)
	if err != nil {
		return nil, err
	}
	if !handled {
		return ParseResponse{}, nil
	}
	if req.FileName != "" {
		source := filepath.Clean(req.FileName)
		if runtime.GOOS == "windows" && strings.EqualFold(filepath.Clean(stored.FileName), source) {
			source = filepath.Clean(stored.FileName)
		} else if req.Path != "" {
			base := filepath.Base(req.Path)
			if filepath.IsAbs(source) {
				source = base
			} else if strings.EqualFold(filepath.Base(source), base) {
				source = filepath.Join(filepath.Dir(source), base)
			}
		}
		if validCredentialFileName(source) {
			stored.FileName = source
		}
	}
	auth, err := authFromCredential(stored, metadata)
	if err != nil {
		return nil, err
	}
	return ParseResponse{Handled: true, Auth: auth}, nil
}

func credentialFromJSON(raw []byte) (credential, map[string]any, bool, error) {
	var marker struct {
		Provider       string `json:"provider"`
		Type           string `json:"type"`
		CredentialType string `json:"credential_type"`
		Version        int    `json:"version"`
	}
	if err := json.Unmarshal(raw, &marker); err != nil {
		return credential{}, nil, false, failure("invalid_credentials", "invalid browser credential markers", 400)
	}
	if marker.Provider != provider || marker.Type != provider || marker.CredentialType != "browser" || marker.Version != credentialVersion {
		return credential{}, nil, false, nil
	}
	if err := validateStrictJSONKeys(raw); err != nil {
		return credential{}, nil, true, failure("invalid_credentials", err.Error(), 400)
	}
	var stored credential
	if err := json.Unmarshal(raw, &stored); err != nil {
		return credential{}, nil, true, failure("invalid_credentials", "invalid WorkBuddy browser credentials", 400)
	}
	var metadata map[string]any
	if err := json.Unmarshal(raw, &metadata); err != nil {
		return credential{}, nil, true, failure("invalid_credentials", "invalid WorkBuddy browser credentials", 400)
	}
	for _, field := range []string{"api_key", "apiKey", "endpoint", "base_url", "baseURL", "authID"} {
		if _, exists := metadata[field]; exists {
			return credential{}, nil, true, failure("invalid_credentials", "unsupported WorkBuddy browser credential fields", 400)
		}
	}
	return stored, metadata, true, nil
}

const (
	workbuddyAIAppVersion      = globalAppVersion
	workbuddyAIElectronChrome  = "138.0.7204.251"
	workbuddyAIElectronVersion = "37.10.3"
)

// workbuddyAICheckinUserAgent always uses a coherent macOS Electron UA so
// international check-in matches the virtual macOS arm64 desktop profile
// regardless of whether CPA runs on a Linux server.
func workbuddyAICheckinUserAgent() string {
	return "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) WorkBuddyAI/" + workbuddyAIAppVersion + " workbuddy-ai/" + workbuddyAIAppVersion + " Chrome/" + workbuddyAIElectronChrome + " Electron/" + workbuddyAIElectronVersion + " Safari/537.36"
}

// RequestHeaders binds authenticated requests to this persisted identity. Host
// metadata and request headers cannot override its selected enterprise scope.
func (auth AuthData) RequestHeaders() (map[string][]string, error) {
	stored, _, handled, err := credentialFromJSON(auth.StorageJSON)
	if err != nil {
		return nil, err
	}
	if auth.Provider != provider || !handled {
		return nil, failure("invalid_credentials", "unsupported WorkBuddy browser credentials", 400)
	}
	chosen, err := credentialSite(stored)
	if err != nil {
		return nil, err
	}
	id, _, err := credentialIdentity(stored)
	if err != nil {
		return nil, err
	}
	expectedFileName := stored.FileName
	if auth.FileName != "" && expectedFileName == "" {
		expectedFileName = id + ".json"
	}
	if auth.ID != id || (auth.FileName != "" && auth.FileName != expectedFileName) {
		return nil, failure("identity_mismatch", "credential scope does not match the selected account", 400)
	}
	av := defaultAppVersionForSite(chosen.id)
	product := "WorkBuddy"
	if chosen.id == "workbuddy-ai" {
		product = "workbuddy-ai"
	}
	headers := map[string][]string{
		"Authorization":     {"Bearer " + stored.AccessToken},
		"X-User-Id":         {stored.UID},
		"X-Domain":          {requestDomain(chosen, stored.Domain)},
		"User-Agent":        {"WorkBuddy/" + av + " " + chosen.appName + "/" + av + " CLI/" + cliVersion},
		"X-Requested-With":  {"XMLHttpRequest"},
		"X-Product":         {"SaaS"},
		"X-IDE-Type":        {"WorkBuddy"},
		"X-Agent-Intent":    {"craft"},
		"X-Agent-Purpose":   {"conversation"},
		"X-IDE-Name":        {"WorkBuddy"},
		"X-IDE-Version":     {av},
		"X-Client-Version":  {av},
		"X-Client-Platform": {"macos"},
		"X-Client-Product":  {product},
	}
	if stored.EnterpriseID != "" {
		headers["X-Enterprise-Id"] = []string{stored.EnterpriseID}
		headers["X-Tenant-Id"] = []string{stored.EnterpriseID}
	}
	return headers, nil
}
