package autosms

import (
	"fmt"
	"net/http"
	"net/url"
	"time"
)

const (
	StatusWaiting = "waiting"
	StatusRunning = "running"
	StatusRetry   = "retry"
	StatusSuccess = "success"
	StatusFailed  = "failed"
	StatusStopped = "stopped"
)

type Error struct {
	Code    string
	Message string
}

func (e *Error) Error() string {
	if e == nil {
		return ""
	}
	if e.Code == "" {
		return e.Message
	}
	return e.Code + ": " + e.Message
}

type Metadata struct {
	Name             string        `json:"Name"`
	Version          string        `json:"Version"`
	Author           string        `json:"Author"`
	GitHubRepository string        `json:"GitHubRepository"`
	Logo             string        `json:"Logo"`
	ConfigFields     []ConfigField `json:"ConfigFields"`
}

type ConfigField struct {
	Name        string `json:"Name"`
	Type        string `json:"Type"`
	Default     any    `json:"Default,omitempty"`
	EnumValues  []any  `json:"EnumValues,omitempty"`
	Description string `json:"Description"`
}

type ResourceRoute struct {
	Path        string `json:"Path"`
	Menu        string `json:"Menu"`
	Description string `json:"Description"`
}

type ManagementRoute struct {
	Method      string `json:"Method"`
	Path        string `json:"Path"`
	Description string `json:"Description"`
}

type ManagementRequest struct {
	Method         string      `json:"method"`
	Path           string      `json:"path"`
	Headers        http.Header `json:"headers"`
	Query          url.Values  `json:"query"`
	Body           []byte      `json:"body"`
	HostCallbackID string      `json:"host_callback_id,omitempty"`
}

type ManagementResponse struct {
	StatusCode int         `json:"StatusCode"`
	Headers    http.Header `json:"Headers"`
	Body       []byte      `json:"Body"`
}

type Options struct {
	Home           string
	AutoStart      *bool
	SentinelAssets map[string][]byte
}

type Host interface {
	SaveAuth(name string, raw []byte) (string, error)
	Log(level, message string)
}

type Account struct {
	ID             string            `json:"id"`
	Email          string            `json:"email"`
	Password       string            `json:"password,omitempty"`
	TOTPSecret     string            `json:"totp_secret,omitempty"`
	Status         string            `json:"status"`
	Stage          string            `json:"stage"`
	Message        string            `json:"message"`
	Attempts       int               `json:"attempts"`
	MaxAttempts    int               `json:"max_attempts"`
	NextRetryAt    string            `json:"next_retry_at,omitempty"`
	LastError      string            `json:"last_error,omitempty"`
	LastErrorCode  string            `json:"last_error_code,omitempty"`
	CredentialPath string            `json:"credential_path,omitempty"`
	CredentialName string            `json:"credential_name,omitempty"`
	PhoneMasked    string            `json:"phone_masked,omitempty"`
	CreatedAt      string            `json:"created_at"`
	UpdatedAt      string            `json:"updated_at"`
	StartedAt      string            `json:"started_at,omitempty"`
	FinishedAt     string            `json:"finished_at,omitempty"`
	Checks         map[string]*Check `json:"checks"`
}

type Check struct {
	Key       string `json:"key"`
	Label     string `json:"label"`
	Status    string `json:"status"`
	Detail    string `json:"detail,omitempty"`
	UpdatedAt string `json:"updated_at,omitempty"`
}

type LogEvent struct {
	Time    string `json:"time"`
	Level   string `json:"level"`
	Actor   string `json:"actor,omitempty"`
	Message string `json:"message"`
}

type Config struct {
	SMSProvider        string `json:"sms_provider"`
	HeroAPIKey         string `json:"hero_api_key"`
	HeroBaseURL        string `json:"hero_base_url"`
	HeroService        string `json:"hero_service"`
	HeroCountries      string `json:"hero_countries"`
	HeroMaxPrice       string `json:"hero_max_price"`
	GenericAcquireURL  string `json:"generic_acquire_url"`
	GenericAcquireBody string `json:"generic_acquire_body"`
	GenericPollURL     string `json:"generic_poll_url"`
	GenericPollBody    string `json:"generic_poll_body"`
	GenericCompleteURL string `json:"generic_complete_url"`
	GenericCancelURL   string `json:"generic_cancel_url"`
	GenericHeaders     string `json:"generic_headers"`
	GenericIDPath      string `json:"generic_id_path"`
	GenericPhonePath   string `json:"generic_phone_path"`
	GenericCodePath    string `json:"generic_code_path"`
	GenericStatusPath  string `json:"generic_status_path"`
	GenericMethod      string `json:"generic_method"`
	PollInterval       int    `json:"poll_interval"`
	CodeWait           int    `json:"code_wait"`
	PhoneAttempts      int    `json:"phone_attempts"`
	RequestTimeout     int    `json:"request_timeout"`
	RetryDelay         int    `json:"retry_delay"`
	MaxRetryDelay      int    `json:"max_retry_delay"`
	ContinueUntilOK    bool   `json:"continue_until_ok"`
	MaxAttempts        int    `json:"max_attempts"`
	ProxyURL           string `json:"proxy_url"`
	UserAgent          string `json:"user_agent"`
	Locale             string `json:"locale"`
	Timezone           string `json:"timezone"`
	AutoStart          bool   `json:"auto_start"`
	NodePath           string `json:"node_path"`
	CancelMinDelay     int    `json:"cancel_min_delay"`
}

func defaultConfig() Config {
	return Config{
		SMSProvider:       "hero",
		HeroBaseURL:       "https://hero-sms.com/stubs/handler_api.php",
		HeroService:       "dr",
		HeroCountries:     "33",
		HeroMaxPrice:      "",
		GenericMethod:     "GET",
		GenericIDPath:     "id",
		GenericPhonePath:  "phone",
		GenericCodePath:   "code",
		GenericStatusPath: "status",
		PollInterval:      5,
		CodeWait:          120,
		PhoneAttempts:     10,
		RequestTimeout:    30,
		RetryDelay:        60,
		MaxRetryDelay:     1800,
		ContinueUntilOK:   true,
		MaxAttempts:       0,
		UserAgent:         "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/149.0.0.0 Safari/537.36",
		Locale:            "en-US",
		Timezone:          "Asia/Singapore",
		AutoStart:         true,
		CancelMinDelay:    0,
	}
}

type persistedState struct {
	Version      int        `json:"version"`
	Config       Config     `json:"config"`
	Accounts     []*Account `json:"accounts"`
	Logs         []LogEvent `json:"logs"`
	WorkerWanted bool       `json:"worker_wanted"`
}

type AccountInput struct {
	Email      string
	Password   string
	TOTPSecret string
}

type ImportResult struct {
	Parsed   int      `json:"parsed"`
	Inserted int      `json:"inserted"`
	Updated  int      `json:"updated"`
	Invalid  int      `json:"invalid"`
	Errors   []string `json:"errors,omitempty"`
}

type ActionRequest struct {
	Action string   `json:"action"`
	IDs    []string `json:"ids"`
	Text   string   `json:"text"`
	Config *Config  `json:"config"`
}

type StatusView struct {
	PluginID       string     `json:"plugin_id"`
	Version        string     `json:"version"`
	WorkerRunning  bool       `json:"worker_running"`
	WorkerMode     string     `json:"worker_mode"`
	Home           string     `json:"home"`
	Config         ConfigView `json:"config"`
	Accounts       []Account  `json:"accounts"`
	Logs           []LogEvent `json:"logs"`
	Counts         Counts     `json:"counts"`
	LastWorkerWake string     `json:"last_worker_wake,omitempty"`
	Now            string     `json:"now"`
}

type Counts struct {
	Total   int `json:"total"`
	Waiting int `json:"waiting"`
	Running int `json:"running"`
	Retry   int `json:"retry"`
	Success int `json:"success"`
	Failed  int `json:"failed"`
	Stopped int `json:"stopped"`
}

type ConfigView struct {
	SMSProvider        string `json:"sms_provider"`
	HeroAPIKeySet      bool   `json:"hero_api_key_set"`
	HeroAPIKeyHint     string `json:"hero_api_key_hint,omitempty"`
	HeroBaseURL        string `json:"hero_base_url"`
	HeroService        string `json:"hero_service"`
	HeroCountries      string `json:"hero_countries"`
	HeroMaxPrice       string `json:"hero_max_price"`
	GenericAcquireURL  string `json:"generic_acquire_url"`
	GenericAcquireBody string `json:"generic_acquire_body"`
	GenericPollURL     string `json:"generic_poll_url"`
	GenericPollBody    string `json:"generic_poll_body"`
	GenericCompleteURL string `json:"generic_complete_url"`
	GenericCancelURL   string `json:"generic_cancel_url"`
	GenericHeaders     string `json:"generic_headers"`
	GenericIDPath      string `json:"generic_id_path"`
	GenericPhonePath   string `json:"generic_phone_path"`
	GenericCodePath    string `json:"generic_code_path"`
	GenericStatusPath  string `json:"generic_status_path"`
	GenericMethod      string `json:"generic_method"`
	PollInterval       int    `json:"poll_interval"`
	CodeWait           int    `json:"code_wait"`
	PhoneAttempts      int    `json:"phone_attempts"`
	RequestTimeout     int    `json:"request_timeout"`
	RetryDelay         int    `json:"retry_delay"`
	MaxRetryDelay      int    `json:"max_retry_delay"`
	ContinueUntilOK    bool   `json:"continue_until_ok"`
	MaxAttempts        int    `json:"max_attempts"`
	ProxyURL           string `json:"proxy_url"`
	ProxyURLSet        bool   `json:"proxy_url_set"`
	UserAgent          string `json:"user_agent"`
	Locale             string `json:"locale"`
	Timezone           string `json:"timezone"`
	AutoStart          bool   `json:"auto_start"`
	NodePath           string `json:"node_path"`
	CancelMinDelay     int    `json:"cancel_min_delay"`
}

func nowText() string {
	return time.Now().UTC().Format(time.RFC3339)
}

func maskEmail(value string) string {
	value = trimSpace(value)
	at := -1
	for i := 0; i < len(value); i++ {
		if value[i] == '@' {
			at = i
			break
		}
	}
	if at < 0 {
		return "***"
	}
	local := value[:at]
	if len(local) <= 2 {
		local = local[:1] + "***"
	} else {
		local = local[:2] + "***"
	}
	return local + value[at:]
}

func maskPhone(phone string) string {
	phone = trimSpace(phone)
	if len(phone) <= 4 {
		return "****"
	}
	return "+" + phone[:1] + "***" + phone[len(phone)-4:]
}

func maskSecret(value string) string {
	value = trimSpace(value)
	if value == "" {
		return ""
	}
	if len(value) <= 8 {
		return "••••"
	}
	return value[:3] + "••••" + value[len(value)-3:]
}

func sanitizeError(err error) (string, string) {
	if err == nil {
		return "", ""
	}
	if typed, ok := err.(*StageError); ok {
		return typed.Code, typed.Message
	}
	return "error", truncate(err.Error(), 500)
}

func truncate(value string, limit int) string {
	value = trimSpace(value)
	if len(value) <= limit {
		return value
	}
	return value[:limit] + "…"
}

func trimSpace(value string) string {
	start, end := 0, len(value)
	for start < end {
		switch value[start] {
		case ' ', '\t', '\r', '\n':
			start++
			continue
		}
		break
	}
	for end > start {
		switch value[end-1] {
		case ' ', '\t', '\r', '\n':
			end--
			continue
		}
		break
	}
	return value[start:end]
}

func ensureStatus(account *Account) {
	if account.Checks == nil {
		account.Checks = map[string]*Check{}
	}
	for _, spec := range checkSpecs {
		if account.Checks[spec.Key] == nil {
			account.Checks[spec.Key] = &Check{Key: spec.Key, Label: spec.Label, Status: "pending"}
		}
	}
}

var checkSpecs = []struct {
	Key   string
	Label string
}{
	{"preflight", "网络预检"},
	{"login", "邮箱/密码"},
	{"mfa", "TOTP 2FA"},
	{"phone", "手机接码"},
	{"oauth", "OAuth 回调"},
	{"token", "Token 交换"},
	{"credential", "凭证落盘"},
}

type StageError struct {
	Stage     string
	Code      string
	Message   string
	Retryable bool
	Fatal     bool
}

func (e *StageError) Error() string {
	return fmt.Sprintf("%s/%s: %s", e.Stage, e.Code, e.Message)
}

func stageErr(stage, code, message string, retryable bool) error {
	return &StageError{Stage: stage, Code: code, Message: message, Retryable: retryable}
}

func fatalErr(stage, code, message string) error {
	return &StageError{Stage: stage, Code: code, Message: message, Fatal: true}
}
