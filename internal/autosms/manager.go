package autosms

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

type Manager struct {
	host       Host
	store      *store
	home       string
	sentinel   map[string][]byte
	mu         sync.RWMutex
	state      persistedState
	workerCtx  context.Context
	workerStop context.CancelFunc
	workerDone chan struct{}
	wake       chan struct{}
	running    bool
	lastWake   string
}

func NewManager(host Host, opts Options) *Manager {
	home := trimSpace(opts.Home)
	if home == "" {
		home = defaultHome()
	}
	st, errStore := newStore(home)
	state := persistedState{Version: stateVersion, Config: defaultConfig()}
	var errLoad error
	if st != nil {
		if loaded, err := st.load(); err == nil {
			state = loaded
		} else {
			errLoad = err
		}
	}
	if opts.AutoStart != nil {
		state.Config.AutoStart = *opts.AutoStart
	}
	normalizeConfig(&state.Config)
	normalizeAccounts(&state)
	m := &Manager{
		host:     host,
		store:    st,
		home:     home,
		sentinel: opts.SentinelAssets,
		state:    state,
		wake:     make(chan struct{}, 1),
	}
	if errStore != nil {
		m.appendLogLocked("error", "store", "状态目录不可用，仅内存运行："+errStore.Error())
	} else if errLoad != nil {
		m.appendLogLocked("warn", "store", "读取状态失败，已使用默认配置："+errLoad.Error())
	}
	if m.state.WorkerWanted || m.state.Config.AutoStart {
		m.startWorkerLocked()
	}
	return m
}

func OptionsFromConfigYAML(configYAML []byte) Options {
	values := parseFlatYAML(string(configYAML))
	options := Options{Home: trimSpace(values["home"])}
	if value, ok := values["auto_start"]; ok {
		autoStart := strings.EqualFold(trimSpace(value), "true")
		options.AutoStart = &autoStart
	}
	return options
}

func normalizeAccounts(state *persistedState) {
	now := nowText()
	for _, account := range state.Accounts {
		if account == nil {
			continue
		}
		ensureStatus(account)
		if account.Status == StatusRunning {
			account.Status = StatusWaiting
			account.Stage = "恢复"
			account.Message = "上次运行中断，已重新排队"
		}
		if account.Status == "" {
			account.Status = StatusWaiting
		}
		if account.CreatedAt == "" {
			account.CreatedAt = now
		}
		if account.UpdatedAt == "" {
			account.UpdatedAt = now
		}
	}
	if state.Config.SMSProvider == "" {
		state.Config = defaultConfig()
	}
}

func normalizeConfig(config *Config) {
	defaults := defaultConfig()
	if config.SMSProvider == "" {
		config.SMSProvider = defaults.SMSProvider
	}
	if config.HeroBaseURL == "" {
		config.HeroBaseURL = defaults.HeroBaseURL
	}
	if config.HeroService == "" {
		config.HeroService = defaults.HeroService
	}
	if config.HeroCountries == "" {
		config.HeroCountries = defaults.HeroCountries
	}
	if config.GenericMethod == "" {
		config.GenericMethod = defaults.GenericMethod
	}
	if config.GenericIDPath == "" {
		config.GenericIDPath = defaults.GenericIDPath
	}
	if config.GenericPhonePath == "" {
		config.GenericPhonePath = defaults.GenericPhonePath
	}
	if config.GenericCodePath == "" {
		config.GenericCodePath = defaults.GenericCodePath
	}
	if config.GenericStatusPath == "" {
		config.GenericStatusPath = defaults.GenericStatusPath
	}
	if config.UserAgent == "" {
		config.UserAgent = defaults.UserAgent
	}
	if config.Locale == "" {
		config.Locale = defaults.Locale
	}
	if config.Timezone == "" {
		config.Timezone = defaults.Timezone
	}
	config.PollInterval = clamp(config.PollInterval, 1, 60)
	config.CodeWait = clamp(config.CodeWait, 15, 600)
	config.PhoneAttempts = clamp(config.PhoneAttempts, 1, 50)
	config.RequestTimeout = clamp(config.RequestTimeout, 5, 180)
	config.RetryDelay = clamp(config.RetryDelay, 5, 3600)
	config.MaxRetryDelay = clamp(config.MaxRetryDelay, config.RetryDelay, 86400)
	config.MaxAttempts = clamp(config.MaxAttempts, 0, 10000)
	config.CancelMinDelay = clamp(config.CancelMinDelay, 0, 600)
	if config.SMSProvider != "generic" {
		config.SMSProvider = "hero"
	}
}

func (m *Manager) Reconfigure(configYAML []byte) {
	values := parseFlatYAML(string(configYAML))
	m.mu.Lock()
	defer m.mu.Unlock()
	if home := trimSpace(values["home"]); home != "" && home != m.home {
		// The process must not silently move an already opened store.
		m.appendLogLocked("warn", "plugin", "home 变更需重启 CPA 后生效")
	}
	if autoStart, ok := values["auto_start"]; ok {
		m.state.Config.AutoStart = strings.EqualFold(trimSpace(autoStart), "true")
	}
	if m.state.Config.AutoStart {
		m.startWorkerLocked()
	}
	m.persistLocked()
}

func (m *Manager) Shutdown() {
	m.stopWorker(true)
}

func (m *Manager) Quiesce() {
	m.stopWorker(true)
}

func (m *Manager) stopWorker(wait bool) {
	m.mu.Lock()
	m.state.WorkerWanted = false
	cancel := m.workerStop
	m.workerStop = nil
	done := m.workerDone
	m.persistLocked()
	m.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if wait && done != nil {
		select {
		case <-done:
		case <-time.After(10 * time.Second):
		}
	}
}

func (m *Manager) Handle(req ManagementRequest) (int, http.Header, []byte) {
	path := strings.TrimSpace(req.Path)
	method := strings.ToUpper(trimSpace(req.Method))
	headers := http.Header{"Content-Type": []string{"application/json; charset=utf-8"}}
	switch {
	case method == http.MethodGet && strings.HasSuffix(path, "/status"):
		view := m.snapshot()
		raw, _ := json.Marshal(view)
		return http.StatusOK, headers, raw
	case method == http.MethodPost && strings.HasSuffix(path, "/config"):
		var body ActionRequest
		if errDecode := json.NewDecoder(strings.NewReader(string(req.Body))).Decode(&body); errDecode != nil || body.Config == nil {
			return jsonError(http.StatusBadRequest, "invalid config body")
		}
		if errSave := m.SaveConfig(*body.Config); errSave != nil {
			return jsonError(http.StatusBadRequest, errSave.Error())
		}
		return jsonOK(map[string]any{"ok": true})
	case method == http.MethodPost && strings.HasSuffix(path, "/import"):
		var body ActionRequest
		if errDecode := json.NewDecoder(strings.NewReader(string(req.Body))).Decode(&body); errDecode != nil {
			return jsonError(http.StatusBadRequest, "invalid import body")
		}
		result, errImport := m.ImportText(body.Text)
		if errImport != nil {
			return jsonError(http.StatusBadRequest, errImport.Error())
		}
		raw, _ := json.Marshal(result)
		return http.StatusOK, headers, raw
	case method == http.MethodPost && strings.HasSuffix(path, "/action"):
		var body ActionRequest
		if errDecode := json.NewDecoder(strings.NewReader(string(req.Body))).Decode(&body); errDecode != nil {
			return jsonError(http.StatusBadRequest, "invalid action body")
		}
		if errAction := m.Action(body); errAction != nil {
			return jsonError(http.StatusBadRequest, errAction.Error())
		}
		return jsonOK(map[string]any{"ok": true})
	case method == http.MethodGet && strings.HasSuffix(path, "/dashboard"):
		body, errRead := readDashboardAsset()
		if errRead != nil {
			return jsonError(http.StatusInternalServerError, "dashboard unavailable")
		}
		return http.StatusOK, http.Header{"Content-Type": []string{"text/html; charset=utf-8"}}, body
	default:
		return jsonError(http.StatusNotFound, "not found")
	}
}

func (m *Manager) SaveConfig(input Config) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	previous := m.state.Config
	if trimSpace(input.HeroAPIKey) == "" {
		input.HeroAPIKey = previous.HeroAPIKey
	}
	input.ProxyURL = restoreRedactedConfig(input.ProxyURL, previous.ProxyURL)
	input.GenericAcquireURL = restoreRedactedConfig(input.GenericAcquireURL, previous.GenericAcquireURL)
	input.GenericAcquireBody = restoreRedactedConfig(input.GenericAcquireBody, previous.GenericAcquireBody)
	input.GenericPollURL = restoreRedactedConfig(input.GenericPollURL, previous.GenericPollURL)
	input.GenericPollBody = restoreRedactedConfig(input.GenericPollBody, previous.GenericPollBody)
	input.GenericCompleteURL = restoreRedactedConfig(input.GenericCompleteURL, previous.GenericCompleteURL)
	input.GenericCancelURL = restoreRedactedConfig(input.GenericCancelURL, previous.GenericCancelURL)
	input.GenericHeaders = restoreRedactedConfig(input.GenericHeaders, previous.GenericHeaders)
	normalizeConfig(&input)
	if input.SMSProvider == "hero" {
		if trimSpace(input.HeroAPIKey) == "" {
			return fmt.Errorf("HeroSMS API Key 不能为空")
		}
		if trimSpace(input.HeroCountries) == "" {
			return fmt.Errorf("HeroSMS 国家队列不能为空")
		}
	}
	if input.SMSProvider == "generic" {
		if trimSpace(input.GenericAcquireURL) == "" || trimSpace(input.GenericPollURL) == "" {
			return fmt.Errorf("通用接码 API 的取号与轮询 URL 不能为空")
		}
	}
	m.state.Config = input
	if input.AutoStart {
		m.startWorkerLocked()
	}
	m.appendLogLocked("info", "config", "接码与运行配置已保存")
	m.persistLocked()
	return nil
}

func (m *Manager) ImportText(text string) (ImportResult, error) {
	inputs, invalid, parseErrors := parseAccounts(text)
	if len(inputs) == 0 {
		return ImportResult{}, fmt.Errorf("没有解析到有效账号；格式为 email|password|TOTP_SECRET")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	byEmail := map[string]*Account{}
	for _, account := range m.state.Accounts {
		if account != nil {
			byEmail[stringsLower(account.Email)] = account
		}
	}
	result := ImportResult{Parsed: len(inputs), Invalid: invalid, Errors: parseErrors}
	now := nowText()
	for _, input := range inputs {
		key := stringsLower(input.Email)
		existing := byEmail[key]
		if existing == nil {
			account := &Account{
				ID:          accountID(input.Email),
				Email:       input.Email,
				Password:    input.Password,
				TOTPSecret:  input.TOTPSecret,
				Status:      StatusWaiting,
				Stage:       "已导入",
				Message:     "等待单线程队列执行",
				MaxAttempts: m.state.Config.MaxAttempts,
				CreatedAt:   now,
				UpdatedAt:   now,
				Checks:      map[string]*Check{},
			}
			ensureStatus(account)
			m.state.Accounts = append(m.state.Accounts, account)
			byEmail[key] = account
			result.Inserted++
			continue
		}
		existing.Password = input.Password
		existing.TOTPSecret = input.TOTPSecret
		existing.Status = StatusWaiting
		existing.Stage = "素材已更新"
		existing.Message = "等待重新验证"
		existing.UpdatedAt = now
		existing.FinishedAt = ""
		existing.NextRetryAt = ""
		existing.LastError = ""
		existing.LastErrorCode = ""
		existing.Checks = map[string]*Check{}
		ensureStatus(existing)
		result.Updated++
	}
	m.appendLogLocked("info", "import", fmt.Sprintf("导入账号：新增 %d，更新 %d，无效 %d", result.Inserted, result.Updated, result.Invalid))
	if m.state.Config.AutoStart {
		m.startWorkerLocked()
	}
	m.persistLocked()
	return result, nil
}

func (m *Manager) Action(req ActionRequest) error {
	action := stringsLower(trimSpace(req.Action))
	m.mu.Lock()
	defer m.mu.Unlock()
	selected := map[string]bool{}
	for _, id := range req.IDs {
		selected[id] = true
	}
	switch action {
	case "start":
		requeued := 0
		for _, account := range m.state.Accounts {
			if account == nil || account.Status != StatusStopped {
				continue
			}
			account.Status = StatusWaiting
			account.Stage = "重新排队"
			account.Message = "等待继续验证"
			account.NextRetryAt = ""
			account.LastError = ""
			account.LastErrorCode = ""
			account.FinishedAt = ""
			account.UpdatedAt = nowText()
			requeued++
		}
		m.state.WorkerWanted = true
		m.startWorkerLocked()
		m.appendLogLocked("info", "worker", fmt.Sprintf("单线程队列已启动，恢复 %d 个已停止账号", requeued))
		m.persistLocked()
		return nil
	case "stop":
		m.state.WorkerWanted = false
		for _, account := range m.state.Accounts {
			if account == nil {
				continue
			}
			if account.Status == StatusRunning || account.Status == StatusWaiting || account.Status == StatusRetry {
				account.Status = StatusStopped
				account.Stage = "已停止"
				account.Message = "用户停止队列"
				account.NextRetryAt = ""
				account.UpdatedAt = nowText()
			}
		}
		if m.workerStop != nil {
			m.workerStop()
			m.workerStop = nil
		}
		m.appendLogLocked("warn", "worker", "队列已停止")
		m.persistLocked()
		return nil
	case "retry":
		if len(selected) == 0 {
			for _, account := range m.state.Accounts {
				if account != nil && (account.Status == StatusFailed || account.Status == StatusStopped) {
					selected[account.ID] = true
				}
			}
		}
		count := 0
		for _, account := range m.state.Accounts {
			if account == nil || !selected[account.ID] {
				continue
			}
			account.Status = StatusWaiting
			account.Stage = "重新排队"
			account.Message = "等待重新验证"
			account.Attempts = 0
			account.NextRetryAt = ""
			account.LastError = ""
			account.LastErrorCode = ""
			account.FinishedAt = ""
			account.Checks = map[string]*Check{}
			ensureStatus(account)
			count++
		}
		m.state.WorkerWanted = true
		m.startWorkerLocked()
		m.appendLogLocked("info", "worker", fmt.Sprintf("重新排队 %d 个账号", count))
		m.persistLocked()
		return nil
	case "delete":
		if len(selected) == 0 {
			return fmt.Errorf("请选择账号")
		}
		rows := m.state.Accounts[:0]
		removed := 0
		for _, account := range m.state.Accounts {
			if account != nil && selected[account.ID] {
				removed++
				continue
			}
			rows = append(rows, account)
		}
		m.state.Accounts = rows
		m.appendLogLocked("warn", "accounts", fmt.Sprintf("删除 %d 个账号素材（不删除 CPA 凭证）", removed))
		m.wakeWorkerLocked()
		m.persistLocked()
		return nil
	case "wake":
		m.wakeWorkerLocked()
		return nil
	case "clear_logs":
		m.state.Logs = nil
		m.persistLocked()
		return nil
	default:
		return fmt.Errorf("未知操作 %q", req.Action)
	}
}

func (m *Manager) startWorkerLocked() {
	m.state.WorkerWanted = true
	if m.running {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	m.workerCtx = ctx
	m.workerStop = cancel
	m.running = true
	done := make(chan struct{})
	m.workerDone = done
	go func() {
		defer close(done)
		m.workerLoop(ctx)
		m.mu.Lock()
		m.running = false
		m.workerStop = nil
		m.workerCtx = nil
		if m.state.WorkerWanted && hasRunnableAccount(m.state.Accounts) {
			m.startWorkerLocked()
		}
		m.mu.Unlock()
	}()
}

func (m *Manager) wakeWorkerLocked() {
	select {
	case m.wake <- struct{}{}:
	default:
	}
}

func (m *Manager) workerLoop(ctx context.Context) {
	for {
		if ctx.Err() != nil {
			return
		}
		m.mu.Lock()
		if !m.state.WorkerWanted || !hasRunnableAccount(m.state.Accounts) {
			m.mu.Unlock()
			return
		}
		account, wait := m.claimNextLocked()
		if account == nil {
			m.lastWake = nowText()
			m.mu.Unlock()
			if wait <= 0 {
				select {
				case <-ctx.Done():
					return
				case <-m.wake:
				case <-time.After(10 * time.Second):
				}
			} else {
				if wait > 10*time.Second {
					wait = 10 * time.Second
				}
				select {
				case <-ctx.Done():
					return
				case <-m.wake:
				case <-time.After(wait):
				}
			}
			continue
		}
		config := m.state.Config
		m.mu.Unlock()

		errRun := m.runAccount(ctx, account, config)
		if ctx.Err() != nil {
			m.mu.Lock()
			if account.Status == StatusRunning {
				account.Status = StatusWaiting
				account.Stage = "已中断"
				account.Message = "队列中断，已重新排队"
				account.NextRetryAt = ""
				account.UpdatedAt = nowText()
				m.persistLocked()
			}
			m.mu.Unlock()
			return
		}
		m.finishAttempt(account.ID, errRun, config)
	}
}

func hasRunnableAccount(accounts []*Account) bool {
	for _, account := range accounts {
		if account == nil {
			continue
		}
		if account.Status == StatusWaiting || account.Status == StatusRetry {
			return true
		}
	}
	return false
}

func (m *Manager) claimNextLocked() (*Account, time.Duration) {
	if !m.state.WorkerWanted {
		return nil, 0
	}
	now := time.Now()
	var chosen *Account
	var earliest time.Time
	for _, account := range m.state.Accounts {
		if account == nil {
			continue
		}
		switch account.Status {
		case StatusWaiting:
			if chosen == nil || account.CreatedAt < chosen.CreatedAt {
				chosen = account
			}
		case StatusRetry:
			next, _ := time.Parse(time.RFC3339, account.NextRetryAt)
			if next.IsZero() || !next.After(now) {
				if chosen == nil || account.CreatedAt < chosen.CreatedAt {
					chosen = account
				}
			} else if earliest.IsZero() || next.Before(earliest) {
				earliest = next
			}
		}
	}
	if chosen == nil {
		if earliest.IsZero() {
			return nil, 0
		}
		return nil, time.Until(earliest)
	}
	chosen.Status = StatusRunning
	chosen.Stage = "开始验证"
	chosen.Message = "正在建立全新 OAuth 会话"
	chosen.Attempts++
	chosen.StartedAt = firstNonEmpty(chosen.StartedAt, nowText())
	chosen.UpdatedAt = nowText()
	chosen.NextRetryAt = ""
	chosen.Checks = map[string]*Check{}
	ensureStatus(chosen)
	m.persistLocked()
	return chosen, 0
}

func (m *Manager) finishAttempt(accountID string, errRun error, config Config) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var account *Account
	for _, item := range m.state.Accounts {
		if item != nil && item.ID == accountID {
			account = item
			break
		}
	}
	if account == nil {
		return
	}
	account.UpdatedAt = nowText()
	if errRun == nil {
		account.Status = StatusSuccess
		account.Stage = "已完成"
		account.Message = "OAuth 凭证已写入 CPA 凭证目录"
		account.NextRetryAt = ""
		account.LastError = ""
		account.LastErrorCode = ""
		account.FinishedAt = nowText()
		m.appendLogLocked("info", "worker", "账号验证成功："+maskEmail(account.Email))
		m.persistLocked()
		return
	}
	if typed, ok := errRun.(*StageError); ok {
		account.LastError = typed.Message
		account.LastErrorCode = typed.Code
		account.Stage = typed.Stage
		if typed.Fatal {
			account.Status = StatusFailed
			account.Message = typed.Message
			account.FinishedAt = nowText()
			m.appendLogLocked("error", "worker", fmt.Sprintf("%s 失败（%s）：%s", maskEmail(account.Email), typed.Code, typed.Message))
			m.persistLocked()
			return
		}
	} else {
		account.LastError = truncate(errRun.Error(), 500)
		account.LastErrorCode = "error"
	}
	if !config.ContinueUntilOK {
		limit := config.MaxAttempts
		if limit <= 0 {
			limit = 1
		}
		if account.Attempts >= limit {
			account.Status = StatusFailed
			account.Stage = "达到重试上限"
			account.Message = truncate(firstNonEmpty(account.LastError, "验证失败"), 500)
			account.FinishedAt = nowText()
			m.appendLogLocked("error", "worker", fmt.Sprintf("%s 达到重试上限", maskEmail(account.Email)))
			m.persistLocked()
			return
		}
	}
	delay := nextBackoff(account.Attempts, config.RetryDelay, config.MaxRetryDelay)
	account.Status = StatusRetry
	account.Stage = "等待重试"
	account.Message = fmt.Sprintf("%s；%s 后重试", truncate(account.LastError, 240), humanDuration(delay))
	account.NextRetryAt = time.Now().Add(delay).UTC().Format(time.RFC3339)
	m.appendLogLocked("warn", "worker", fmt.Sprintf("%s 本轮回失败，%s 后重试：%s", maskEmail(account.Email), humanDuration(delay), account.LastError))
	m.persistLocked()
}

func (m *Manager) setCheck(accountID, key, status, detail string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, account := range m.state.Accounts {
		if account == nil || account.ID != accountID {
			continue
		}
		ensureStatus(account)
		check := account.Checks[key]
		if check == nil {
			check = &Check{Key: key, Label: key, Status: status}
			account.Checks[key] = check
		}
		check.Status = status
		if detail != "" {
			check.Detail = truncate(redactText(detail), 300)
		}
		check.UpdatedAt = nowText()
		account.Stage = check.Label
		if status == "running" {
			account.Message = check.Label + "进行中"
		} else if status == "ok" {
			account.Message = check.Label + "通过"
		} else if status == "failed" {
			account.Message = check.Label + "失败"
		}
		account.UpdatedAt = nowText()
		m.persistLocked()
		return
	}
}

func (m *Manager) snapshot() StatusView {
	m.mu.RLock()
	defer m.mu.RUnlock()
	accounts := make([]Account, 0, len(m.state.Accounts))
	counts := Counts{}
	for _, account := range m.state.Accounts {
		if account == nil {
			continue
		}
		copyAccount := *account
		copyAccount.Password = ""
		copyAccount.TOTPSecret = ""
		copyAccount.Checks = map[string]*Check{}
		ensureStatus(&copyAccount)
		for key, check := range account.Checks {
			if check == nil {
				continue
			}
			copied := *check
			copyAccount.Checks[key] = &copied
		}
		accounts = append(accounts, copyAccount)
		counts.Total++
		switch copyAccount.Status {
		case StatusWaiting:
			counts.Waiting++
		case StatusRunning:
			counts.Running++
		case StatusRetry:
			counts.Retry++
		case StatusSuccess:
			counts.Success++
		case StatusFailed:
			counts.Failed++
		case StatusStopped:
			counts.Stopped++
		}
	}
	logs := append([]LogEvent(nil), m.state.Logs...)
	return StatusView{
		PluginID:       "cpa-auto-sms",
		Version:        "0.1.0",
		WorkerRunning:  m.running,
		WorkerMode:     "single-thread",
		Home:           m.home,
		Config:         publicConfig(m.state.Config),
		Accounts:       accounts,
		Logs:           logs,
		Counts:         counts,
		LastWorkerWake: m.lastWake,
		Now:            nowText(),
	}
}

func publicConfig(config Config) ConfigView {
	view := ConfigView{
		SMSProvider:        config.SMSProvider,
		HeroAPIKeySet:      trimSpace(config.HeroAPIKey) != "",
		HeroAPIKeyHint:     maskSecret(config.HeroAPIKey),
		HeroBaseURL:        config.HeroBaseURL,
		HeroService:        config.HeroService,
		HeroCountries:      config.HeroCountries,
		HeroMaxPrice:       config.HeroMaxPrice,
		GenericAcquireURL:  redactConfigText(config.GenericAcquireURL),
		GenericAcquireBody: redactConfigText(config.GenericAcquireBody),
		GenericPollURL:     redactConfigText(config.GenericPollURL),
		GenericPollBody:    redactConfigText(config.GenericPollBody),
		GenericCompleteURL: redactConfigText(config.GenericCompleteURL),
		GenericCancelURL:   redactConfigText(config.GenericCancelURL),
		GenericHeaders:     redactConfigText(config.GenericHeaders),
		GenericIDPath:      config.GenericIDPath,
		GenericPhonePath:   config.GenericPhonePath,
		GenericCodePath:    config.GenericCodePath,
		GenericStatusPath:  config.GenericStatusPath,
		GenericMethod:      config.GenericMethod,
		PollInterval:       config.PollInterval,
		CodeWait:           config.CodeWait,
		PhoneAttempts:      config.PhoneAttempts,
		RequestTimeout:     config.RequestTimeout,
		RetryDelay:         config.RetryDelay,
		MaxRetryDelay:      config.MaxRetryDelay,
		ContinueUntilOK:    config.ContinueUntilOK,
		MaxAttempts:        config.MaxAttempts,
		ProxyURL:           redactConfigText(config.ProxyURL),
		ProxyURLSet:        trimSpace(config.ProxyURL) != "",
		UserAgent:          config.UserAgent,
		Locale:             config.Locale,
		Timezone:           config.Timezone,
		AutoStart:          config.AutoStart,
		NodePath:           config.NodePath,
		CancelMinDelay:     config.CancelMinDelay,
	}
	return view
}

func jsonOK(value any) (int, http.Header, []byte) {
	raw, _ := json.Marshal(value)
	return http.StatusOK, http.Header{"Content-Type": []string{"application/json; charset=utf-8"}}, raw
}

func jsonError(status int, message string) (int, http.Header, []byte) {
	raw, _ := json.Marshal(map[string]any{"ok": false, "error": message})
	return status, http.Header{"Content-Type": []string{"application/json; charset=utf-8"}}, raw
}

func humanDuration(value time.Duration) string {
	if value < time.Minute {
		return fmt.Sprintf("%d 秒", int(value.Seconds()))
	}
	if value < time.Hour {
		return fmt.Sprintf("%d 分钟", int(value.Minutes()))
	}
	return fmt.Sprintf("%.1f 小时", value.Hours())
}

func parseFlatYAML(text string) map[string]string {
	out := map[string]string{}
	for _, raw := range splitLines(text) {
		line := trimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "- ") {
			continue
		}
		index := strings.Index(line, ":")
		if index <= 0 {
			continue
		}
		key := stringsLower(trimSpace(line[:index]))
		value := trimSpace(line[index+1:])
		if value == "" {
			continue
		}
		value = strings.Trim(value, `"'`)
		out[key] = value
	}
	return out
}

func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	if errMkdir := os.MkdirAll(filepath.Dir(path), 0o700); errMkdir != nil {
		return errMkdir
	}
	temp := path + ".tmp-" + randomHex(4)
	if errWrite := os.WriteFile(temp, data, mode); errWrite != nil {
		return errWrite
	}
	if errRename := os.Rename(temp, path); errRename != nil {
		_ = os.Remove(temp)
		return errRename
	}
	return nil
}

func sortAccounts(accounts []*Account) {
	sort.SliceStable(accounts, func(i, j int) bool {
		return accounts[i].CreatedAt < accounts[j].CreatedAt
	})
}

func headerValues(headers http.Header, key string) string {
	if headers == nil {
		return ""
	}
	return strings.Join(headers.Values(key), ", ")
}

func queryValue(query url.Values, key string) string {
	if query == nil {
		return ""
	}
	return query.Get(key)
}
