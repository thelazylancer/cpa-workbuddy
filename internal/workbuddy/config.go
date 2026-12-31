package workbuddy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

const (
	DefaultAutoCheckinTime           = "09:00"
	AutoCheckinJitter                = 3 * 3600 // +/- 3 hours in seconds
	DefaultQuotaGuardTTLSeconds      = 300
	MinQuotaGuardTTLSeconds          = 10
	MaxQuotaGuardTTLSeconds          = 86400
	FallbackModeOff                  = "off"
	FallbackModeNovice               = "novice"
	FallbackModeAdvanced             = "advanced"
	FallbackModePure                 = "pure"
	FallbackModeSmart                = "smart"
	DefaultFallbackFreeModels        = "hy4.1-flash,kimi-k3.2-flash"
	DefaultFallbackPaidModel         = "deepseek-v4.1-flash-sg"
	TitleInterceptOff                = "off"
	TitleInterceptLocal              = "local"
	TitleInterceptFallback           = "fallback"
	ToolObfuscationAuto              = "auto"
	ToolObfuscationAlways            = "always"
	ToolObfuscationOff               = "off"
	MinFirstEventTimeoutSeconds      = 5
	MaxFirstEventTimeoutSeconds      = 600
	DefaultFallbackFirstEventTimeout = 45 * time.Second
	DefaultSessionHeartbeatMinutes   = 30
	MinSessionHeartbeatMinutes       = 5
	MaxSessionHeartbeatMinutes       = 1440
	CNOutboundProfileDesktop         = "desktop"
	CNOutboundProfileLinuxCLI        = "linux_cli"
)
const ConfigPathEnv = "CPA_WORKBUDDY_CONFIG_PATH"

// PluginConfig holds plugin-level runtime settings configured under
// plugins.configs.cpa-workbuddy or the embedded control panel.
type PluginConfig struct {
	CNModelPrefix             bool    `json:"cn_model_prefix" yaml:"cn_model_prefix"`
	IntlModelPrefix           bool    `json:"intl_model_prefix" yaml:"intl_model_prefix"`
	SmartModelAggregation     bool    `json:"smart_model_aggregation" yaml:"smart_model_aggregation"`
	BlockPaidAfterFree        bool    `json:"block_paid_after_free" yaml:"block_paid_after_free"`
	ExcludeAutoModels         bool    `json:"exclude_auto_models" yaml:"exclude_auto_models"`
	AutoCheckinEnabled        bool    `json:"auto_checkin_enabled" yaml:"auto_checkin_enabled"`
	AutoCheckinTime           string  `json:"auto_checkin_time" yaml:"auto_checkin_time"`
	MinCreditThreshold        float64 `json:"min_credit_threshold" yaml:"min_credit_threshold"`
	QuotaGuardTTLSeconds      int     `json:"quota_guard_ttl_seconds" yaml:"quota_guard_ttl_seconds"`
	FallbackMode              string  `json:"fallback_mode" yaml:"fallback_mode"`
	FallbackFreeModels        string  `json:"fallback_free_models" yaml:"fallback_free_models"`
	FallbackPaidModel         string  `json:"fallback_paid_model" yaml:"fallback_paid_model"`
	FallbackPrimaryModels     string  `json:"fallback_primary_models,omitempty" yaml:"fallback_primary_models"`
	FirstEventTimeoutSeconds  int     `json:"first_event_timeout_seconds,omitempty" yaml:"first_event_timeout_seconds"`
	TitleInterceptionMode     string  `json:"title_interception_mode,omitempty" yaml:"title_interception_mode"`
	ToolObfuscationMode       string  `json:"tool_obfuscation_mode,omitempty" yaml:"tool_obfuscation_mode"`
	StreamResumeEnabled       bool    `json:"stream_resume_enabled,omitempty" yaml:"stream_resume_enabled"`
	ClientAppVersion          string  `json:"client_app_version,omitempty" yaml:"client_app_version"`
	ClientCLIVersion          string  `json:"client_cli_version,omitempty" yaml:"client_cli_version"`
	CNOutboundProfile         string  `json:"cn_outbound_profile,omitempty" yaml:"cn_outbound_profile"`
	DeviceToken               string  `json:"device_token,omitempty" yaml:"device_token"`
	DeviceTokenPath           string  `json:"device_token_path,omitempty" yaml:"device_token_path"`
	DeviceTokenIntl           bool    `json:"device_token_intl,omitempty" yaml:"device_token_intl"`
	CNBackupOriginEnabled     bool    `json:"cn_backup_origin_enabled" yaml:"cn_backup_origin_enabled"`
	PromptCacheKeyEnabled     bool    `json:"prompt_cache_key_enabled" yaml:"prompt_cache_key_enabled"`
	StreamToolRecoveryEnabled bool    `json:"stream_tool_recovery_enabled" yaml:"stream_tool_recovery_enabled"`
	GrowthTasksEnabled        bool    `json:"growth_tasks_enabled,omitempty" yaml:"growth_tasks_enabled"`
	SessionHeartbeatEnabled   bool    `json:"session_heartbeat_enabled" yaml:"session_heartbeat_enabled"`
	SessionHeartbeatMinutes   int     `json:"session_heartbeat_minutes" yaml:"session_heartbeat_minutes"`
}

// ConfigField describes a plugin configuration field exposed in plugin.register metadata.
type ConfigField struct {
	Name        string   `json:"Name"`
	Type        string   `json:"Type"`
	Default     any      `json:"Default,omitempty"`
	EnumValues  []string `json:"EnumValues,omitempty"`
	Description string   `json:"Description,omitempty"`
}

// DefaultPluginConfig returns the default WorkBuddy plugin configuration.
func DefaultPluginConfig() PluginConfig {
	return PluginConfig{
		CNModelPrefix:             true,
		IntlModelPrefix:           true,
		SmartModelAggregation:     true,
		BlockPaidAfterFree:        false,
		ExcludeAutoModels:         true,
		AutoCheckinEnabled:        true,
		AutoCheckinTime:           DefaultAutoCheckinTime,
		MinCreditThreshold:        0,
		QuotaGuardTTLSeconds:      DefaultQuotaGuardTTLSeconds,
		FallbackMode:              FallbackModeOff,
		FallbackFreeModels:        DefaultFallbackFreeModels,
		FallbackPaidModel:         DefaultFallbackPaidModel,
		CNBackupOriginEnabled:     true,
		PromptCacheKeyEnabled:     true,
		StreamToolRecoveryEnabled: true,
		SessionHeartbeatEnabled:   true,
		SessionHeartbeatMinutes:   DefaultSessionHeartbeatMinutes,
	}
}

// ConfigFields returns CPA Metadata.ConfigFields descriptors for management UIs.
func ConfigFields() []ConfigField {
	return []ConfigField{
		{
			Name:        "cn_model_prefix",
			Type:        "boolean",
			Default:     true,
			Description: "Prefix domestic WorkBuddy (CN) model IDs with wb/",
		},
		{
			Name:        "intl_model_prefix",
			Type:        "boolean",
			Default:     true,
			Description: "Prefix international WorkBuddy AI model IDs with wb-ai/",
		},
		{
			Name:        "smart_model_aggregation",
			Type:        "boolean",
			Default:     true,
			Description: "Aggregate regional/free model variants into clean IDs and prefer free variants when routing",
		},
		{
			Name:        "block_paid_after_free",
			Type:        "boolean",
			Default:     false,
			Description: "Record models that were free and block requests if the free marker disappears instead of routing to paid variants",
		},
		{
			Name:        "exclude_auto_models",
			Type:        "boolean",
			Default:     true,
			Description: "Exclude WorkBuddy built-in auto/default/max routing models (auto, default-model, max-model) from the model list",
		},
		{
			Name:        "auto_checkin_enabled",
			Type:        "boolean",
			Default:     true,
			Description: "Enable daily scheduled check-in (CN and Global)",
		},
		{
			Name:        "auto_checkin_time",
			Type:        "string",
			Default:     DefaultAutoCheckinTime,
			Description: "Daily anchor (HH:MM UTC+8 Beijing time); accounts run at staggered random times within +/-3h",
		},
		{
			Name:        "min_credit_threshold",
			Type:        "number",
			Default:     0,
			Description: "Per-account minimum remaining credits for credit-consuming models; below it the account is skipped (0 disables the guard)",
		},
		{
			Name:        "quota_guard_ttl_seconds",
			Type:        "number",
			Default:     DefaultQuotaGuardTTLSeconds,
			Description: "Cached quota snapshot freshness window in seconds before the guard refreshes it (10-86400)",
		},
		{
			Name:        "fallback_mode",
			Type:        "string",
			Default:     FallbackModeOff,
			EnumValues:  []string{FallbackModeOff, FallbackModeSmart, FallbackModePure, FallbackModeAdvanced, FallbackModeNovice},
			Description: "Per-account 6004 fallback mode for international deepseek-v4.1-flash: off / smart / pure / advanced / novice",
		},
		{
			Name:        "fallback_free_models",
			Type:        "string",
			Default:     DefaultFallbackFreeModels,
			Description: "Comma-separated free fallback models tried in order on 6004 (e.g. hy4.1-flash,kimi-k3.2-flash)",
		},
		{
			Name:        "fallback_paid_model",
			Type:        "string",
			Default:     DefaultFallbackPaidModel,
			Description: "Credit-consuming fallback model used when credits >= min_credit_threshold (e.g. deepseek-v4.1-flash-sg)",
		},
		{
			Name:        "fallback_primary_models",
			Type:        "string",
			Default:     "",
			Description: "Comma-separated primary models that trigger per-account fallback (empty defaults to deepseek-v4.1-flash; * matches any free model)",
		},
		{
			Name:        "first_event_timeout_seconds",
			Type:        "number",
			Default:     0,
			Description: "Streaming first effective output wait limit in seconds before committing downstream (0 disables outside fallback mode; 5-600)",
		},
		{
			Name:        "title_interception_mode",
			Type:        "string",
			Default:     TitleInterceptOff,
			EnumValues:  []string{TitleInterceptOff, TitleInterceptLocal, TitleInterceptFallback},
			Description: "How to handle client session-title generation requests: off / local (synthesize locally) / fallback (synthesize on 429 or upstream failure)",
		},
		{
			Name:        "tool_obfuscation_mode",
			Type:        "string",
			Default:     ToolObfuscationAuto,
			EnumValues:  []string{ToolObfuscationAuto, ToolObfuscationAlways, ToolObfuscationOff},
			Description: "Reversible opaque tool renaming + NBSP description shaping: auto (on 11128 retry) / always / off",
		},
		{
			Name:        "stream_resume_enabled",
			Type:        "boolean",
			Default:     false,
			Description: "Best-effort single continuation for unexpectedly interrupted free-model OpenAI Chat text streams",
		},
		{
			Name:        "client_app_version",
			Type:        "string",
			Default:     "",
			Description: "Optional override for WorkBuddy client app version sent in User-Agent and X-IDE-Version (empty uses built-in default)",
		},
		{
			Name:        "client_cli_version",
			Type:        "string",
			Default:     "",
			Description: "Optional override for WorkBuddy CLI version sent in User-Agent (empty uses built-in default)",
		},
		{
			Name:        "cn_outbound_profile",
			Type:        "string",
			Default:     CNOutboundProfileDesktop,
			EnumValues:  []string{CNOutboundProfileDesktop, CNOutboundProfileLinuxCLI},
			Description: "CN chat outbound identity: desktop (default, WorkBuddy 5.13.x matching login/heartbeat) or linux_cli (CLI/2.192.0)",
		},
		{
			Name:        "device_token",
			Type:        "string",
			Default:     "",
			Description: "Optional static v3:... X-Device-Token (up to 131072 visible ASCII bytes) sent on chat, login, refresh, and billing requests",
		},
		{
			Name:        "device_token_path",
			Type:        "string",
			Default:     "",
			Description: "Optional file path or per-UID directory (<dir>/<uid>.txt or .token) hot-read every 5s for X-Device-Token",
		},
		{
			Name:        "device_token_intl",
			Type:        "boolean",
			Default:     false,
			Description: "Send X-Device-Token on international WorkBuddy AI requests too (default false to avoid linking multiple international accounts)",
		},
		{
			Name:        "cn_backup_origin_enabled",
			Type:        "boolean",
			Default:     true,
			Description: "Enable CN origin failover (copilot.tencent.com -> www.workbuddy.cn -> wb.tencentbuddy.com) on 408/502/503/504",
		},
		{
			Name:        "prompt_cache_key_enabled",
			Type:        "boolean",
			Default:     true,
			Description: "Inject deterministic prompt_cache_key on /v2/chat/completions when omitted to maximize prefix cache hits",
		},
		{
			Name:        "stream_tool_recovery_enabled",
			Type:        "boolean",
			Default:     true,
			Description: "Recover leaked DSML and Hy4 tool-call / thinking markup into structured tool_calls and reasoning_content",
		},
		{
			Name:        "growth_tasks_enabled",
			Type:        "boolean",
			Default:     false,
			Description: "Opt-in personal-account Growth Center claims after check-in (enterprise accounts excluded; halts on 11140)",
		},
		{
			Name:        "session_heartbeat_enabled",
			Type:        "boolean",
			Default:     true,
			Description: "Enable desktop session report and periodic heartbeat (/v2/plugin/auth/sessions/report & heartbeat)",
		},
		{
			Name:        "session_heartbeat_minutes",
			Type:        "number",
			Default:     DefaultSessionHeartbeatMinutes,
			Description: "Fallback session heartbeat interval in minutes when server omits next_heartbeat_seconds (5-1440)",
		},
	}
}

// ParseConfigYAML parses plugin YAML configuration onto DefaultPluginConfig.
func ParseConfigYAML(raw []byte) (PluginConfig, error) {
	cfg := DefaultPluginConfig()
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) || bytes.Equal(trimmed, []byte("{}")) {
		return cfg, nil
	}
	if err := yaml.Unmarshal(trimmed, &cfg); err != nil {
		return PluginConfig{}, failure("invalid_config", fmt.Sprintf("invalid WorkBuddy plugin config YAML: %v", err), 400)
	}
	return normalizeConfig(cfg)
}

func normalizeConfig(cfg PluginConfig) (PluginConfig, error) {
	anchor := strings.TrimSpace(cfg.AutoCheckinTime)
	if anchor == "" {
		anchor = DefaultAutoCheckinTime
	}
	hour, minute, err := parseClockHHMM(anchor)
	if err != nil {
		return PluginConfig{}, err
	}
	cfg.AutoCheckinTime = fmt.Sprintf("%02d:%02d", hour, minute)
	if math.IsNaN(cfg.MinCreditThreshold) || math.IsInf(cfg.MinCreditThreshold, 0) || cfg.MinCreditThreshold < 0 {
		return PluginConfig{}, failure("invalid_config", "min_credit_threshold must be a finite number greater than or equal to 0", 400)
	}
	if cfg.QuotaGuardTTLSeconds < MinQuotaGuardTTLSeconds || cfg.QuotaGuardTTLSeconds > MaxQuotaGuardTTLSeconds {
		return PluginConfig{}, failure("invalid_config", fmt.Sprintf("quota_guard_ttl_seconds must be between %d and %d", MinQuotaGuardTTLSeconds, MaxQuotaGuardTTLSeconds), 400)
	}
	fbMode := strings.ToLower(strings.TrimSpace(cfg.FallbackMode))
	switch fbMode {
	case "", FallbackModeOff, FallbackModeSmart, FallbackModeNovice, FallbackModeAdvanced, FallbackModePure:
		cfg.FallbackMode = fbMode
	default:
		return PluginConfig{}, failure("invalid_config", "fallback_mode must be one of off, smart, pure, advanced, novice", 400)
	}
	cfg.FallbackFreeModels = normalizeModelListCSV(cfg.FallbackFreeModels)
	cfg.FallbackPaidModel = strings.TrimSpace(cfg.FallbackPaidModel)
	cfg.FallbackPrimaryModels = normalizeModelListCSV(cfg.FallbackPrimaryModels)
	if cfg.FirstEventTimeoutSeconds != 0 && (cfg.FirstEventTimeoutSeconds < MinFirstEventTimeoutSeconds || cfg.FirstEventTimeoutSeconds > MaxFirstEventTimeoutSeconds) {
		return PluginConfig{}, failure("invalid_config", fmt.Sprintf("first_event_timeout_seconds must be 0 or between %d and %d", MinFirstEventTimeoutSeconds, MaxFirstEventTimeoutSeconds), 400)
	}
	titleMode := strings.ToLower(strings.TrimSpace(cfg.TitleInterceptionMode))
	switch titleMode {
	case "", TitleInterceptOff, TitleInterceptLocal, TitleInterceptFallback:
		cfg.TitleInterceptionMode = titleMode
	default:
		return PluginConfig{}, failure("invalid_config", "title_interception_mode must be one of off, local, fallback", 400)
	}
	obfMode := strings.ToLower(strings.TrimSpace(cfg.ToolObfuscationMode))
	switch obfMode {
	case "", ToolObfuscationAuto, ToolObfuscationAlways, ToolObfuscationOff:
		cfg.ToolObfuscationMode = obfMode
	default:
		return PluginConfig{}, failure("invalid_config", "tool_obfuscation_mode must be one of auto, always, off", 400)
	}
	cfg.ClientAppVersion = strings.TrimSpace(cfg.ClientAppVersion)
	if cfg.ClientAppVersion != "" && (!safeValue(cfg.ClientAppVersion) || len(cfg.ClientAppVersion) > 32) {
		return PluginConfig{}, failure("invalid_config", "client_app_version must be a safe header value up to 32 bytes", 400)
	}
	cfg.ClientCLIVersion = strings.TrimSpace(cfg.ClientCLIVersion)
	if cfg.ClientCLIVersion != "" && (!safeValue(cfg.ClientCLIVersion) || len(cfg.ClientCLIVersion) > 32) {
		return PluginConfig{}, failure("invalid_config", "client_cli_version must be a safe header value up to 32 bytes", 400)
	}
	cnProfile := strings.ToLower(strings.TrimSpace(cfg.CNOutboundProfile))
	switch cnProfile {
	case "", CNOutboundProfileDesktop, CNOutboundProfileLinuxCLI:
		cfg.CNOutboundProfile = cnProfile
	default:
		return PluginConfig{}, failure("invalid_config", "cn_outbound_profile must be desktop or linux_cli", 400)
	}
	cfg.DeviceToken = strings.TrimSpace(cfg.DeviceToken)
	if cfg.DeviceToken != "" && !validDeviceToken(cfg.DeviceToken) {
		return PluginConfig{}, failure("invalid_config", "device_token must be visible ASCII up to 131072 bytes", 400)
	}
	cfg.DeviceTokenPath = strings.TrimSpace(cfg.DeviceTokenPath)
	if cfg.DeviceTokenPath != "" && (!safeValue(cfg.DeviceTokenPath) || len(cfg.DeviceTokenPath) > 512) {
		return PluginConfig{}, failure("invalid_config", "device_token_path must be a safe path up to 512 bytes", 400)
	}
	if cfg.SessionHeartbeatMinutes == 0 {
		cfg.SessionHeartbeatMinutes = DefaultSessionHeartbeatMinutes
	} else if cfg.SessionHeartbeatMinutes < MinSessionHeartbeatMinutes || cfg.SessionHeartbeatMinutes > MaxSessionHeartbeatMinutes {
		return PluginConfig{}, failure("invalid_config", fmt.Sprintf("session_heartbeat_minutes must be between %d and %d", MinSessionHeartbeatMinutes, MaxSessionHeartbeatMinutes), 400)
	}
	return cfg, nil
}

// Config returns the active WorkBuddy plugin configuration.
func (s *Service) Config() PluginConfig {
	s.cfgMu.RLock()
	defer s.cfgMu.RUnlock()
	return s.cfg
}

func (s *Service) effectiveCNOutboundProfile() string {
	if s.Config().CNOutboundProfile == CNOutboundProfileLinuxCLI {
		return CNOutboundProfileLinuxCLI
	}
	return CNOutboundProfileDesktop
}

// DefaultConfigPath returns the standalone JSON config file path.
func DefaultConfigPath() string {
	if override := strings.TrimSpace(os.Getenv(ConfigPathEnv)); override != "" {
		return override
	}
	if testing.Testing() {
		return ""
	}
	return filepath.Join("data", "cpa-workbuddy", "config.json")
}

// ConfigPath returns the active standalone JSON config file path.
func (s *Service) ConfigPath() string {
	s.cfgMu.RLock()
	defer s.cfgMu.RUnlock()
	return s.configPath
}

// SetConfigPath updates the standalone JSON config file path and loads it if present.
func (s *Service) SetConfigPath(path string) error {
	trimmed := strings.TrimSpace(path)
	s.cfgMu.Lock()
	s.configPath = trimmed
	s.cfgMu.Unlock()
	if trimmed == "" {
		return nil
	}
	loaded, ok, err := loadConfigFromFile(trimmed)
	if err != nil {
		return err
	}
	if ok {
		s.cfgMu.Lock()
		s.cfg = loaded
		s.cfgMu.Unlock()
		s.wakeScheduler()
	}
	return nil
}

// Reconfigure parses plugin YAML from CPA and updates active settings.
// If a standalone JSON config file exists, its values take precedence.
func (s *Service) Reconfigure(configYAML []byte) error {
	cfg, err := ParseConfigYAML(configYAML)
	if err != nil {
		return err
	}
	normalized, err := normalizeConfig(cfg)
	if err != nil {
		return err
	}
	path := s.ConfigPath()
	if path != "" {
		if loaded, ok, loadErr := loadConfigFromFile(path); loadErr != nil {
			return loadErr
		} else if ok {
			normalized = loaded
		}
	}
	s.cfgMu.Lock()
	s.cfg = normalized
	s.cfgMu.Unlock()
	s.wakeScheduler()
	s.wakeHeartbeat()
	return nil
}

// UpdateConfig validates, persists to the standalone JSON config file,
// applies new plugin configuration, and wakes the scheduler.
func (s *Service) UpdateConfig(cfg PluginConfig) error {
	normalized, err := normalizeConfig(cfg)
	if err != nil {
		return err
	}
	path := s.ConfigPath()
	if path != "" {
		if err := saveConfigToFile(path, normalized); err != nil {
			return err
		}
	}
	s.cfgMu.Lock()
	s.cfg = normalized
	s.cfgMu.Unlock()
	s.wakeScheduler()
	s.wakeHeartbeat()
	return nil
}

func loadConfigFromFile(path string) (PluginConfig, bool, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return PluginConfig{}, false, nil
		}
		return PluginConfig{}, false, err
	}
	cfg := DefaultPluginConfig()
	if len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return PluginConfig{}, false, err
		}
	}
	normalized, err := normalizeConfig(cfg)
	if err != nil {
		return PluginConfig{}, false, err
	}
	return normalized, true, nil
}

func saveConfigToFile(path string, cfg PluginConfig) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	tmp, err := os.CreateTemp(dir, ".config-*.json.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func (s *Service) modelPrefixEnabled(siteID string) bool {
	cfg := s.Config()
	switch siteID {
	case "workbuddy":
		return cfg.CNModelPrefix
	case "workbuddy-ai":
		return cfg.IntlModelPrefix
	default:
		return true
	}
}

func (s *Service) smartModelAggregationEnabled() bool {
	return s.Config().SmartModelAggregation
}

func (s *Service) excludeAutoModelsEnabled() bool {
	return s.Config().ExcludeAutoModels
}

func (s *Service) effectiveAppVersion() string {
	if v := strings.TrimSpace(s.Config().ClientAppVersion); v != "" {
		return v
	}
	return appVersion
}

func (s *Service) effectiveCLIVersion() string {
	if v := strings.TrimSpace(s.Config().ClientCLIVersion); v != "" {
		return v
	}
	return cliVersion
}

func (s *Service) effectiveTitleMode() string {
	switch strings.ToLower(strings.TrimSpace(s.Config().TitleInterceptionMode)) {
	case TitleInterceptLocal:
		return TitleInterceptLocal
	case TitleInterceptFallback:
		return TitleInterceptFallback
	default:
		return TitleInterceptOff
	}
}

func (s *Service) effectiveToolObfuscationMode() string {
	switch strings.ToLower(strings.TrimSpace(s.Config().ToolObfuscationMode)) {
	case ToolObfuscationAlways:
		return ToolObfuscationAlways
	case ToolObfuscationOff:
		return ToolObfuscationOff
	default:
		return ToolObfuscationAuto
	}
}

func parseClockHHMM(value string) (int, int, error) {
	parts := strings.Split(value, ":")
	if len(parts) != 2 || len(parts[0]) < 1 || len(parts[0]) > 2 || len(parts[1]) != 2 {
		return 0, 0, failure("invalid_config", "auto_checkin_time must use 24-hour HH:MM format", 400)
	}
	hour, errH := strconv.Atoi(parts[0])
	minute, errM := strconv.Atoi(parts[1])
	if errH != nil || errM != nil || hour < 0 || hour > 23 || minute < 0 || minute > 59 {
		return 0, 0, failure("invalid_config", "auto_checkin_time must be a valid 24-hour time between 00:00 and 23:59", 400)
	}
	return hour, minute, nil
}

func normalizeModelListCSV(raw string) string {
	parts := strings.Split(raw, ",")
	seen := make(map[string]bool, len(parts))
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		id := strings.TrimSpace(p)
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, id)
	}
	return strings.Join(out, ",")
}
