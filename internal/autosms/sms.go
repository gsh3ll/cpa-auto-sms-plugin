package autosms

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type smsActivation struct {
	ID    string
	Phone string
}

type smsProvider interface {
	Acquire(ctx context.Context) (smsActivation, error)
	Sent(ctx context.Context, activationID string)
	Poll(ctx context.Context, activationID string) (string, error)
	Complete(ctx context.Context, activationID string)
	Cancel(ctx context.Context, activationID string)
	Name() string
}

func newSMSProvider(config Config) (smsProvider, error) {
	if config.SMSProvider == "generic" {
		return &genericSMS{config: config, client: smsHTTPClient(config)}, nil
	}
	if trimSpace(config.HeroAPIKey) == "" {
		return nil, fatalErr("phone", "sms_bad_key", "HeroSMS API Key 未配置")
	}
	return &heroSMS{config: config, client: smsHTTPClient(config)}, nil
}

func smsHTTPClient(config Config) *http.Client {
	timeout := time.Duration(config.RequestTimeout) * time.Second
	if timeout < 5*time.Second {
		timeout = 30 * time.Second
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	if proxy := trimSpace(config.ProxyURL); proxy != "" {
		if parsed, errParse := url.Parse(proxy); errParse == nil && parsed.Host != "" {
			transport.Proxy = http.ProxyURL(parsed)
			transport.ProxyConnectHeader = http.Header{}
		}
	}
	return &http.Client{Transport: transport, Timeout: timeout}
}

type heroSMS struct {
	config Config
	client *http.Client
}

func (h *heroSMS) Name() string { return "HeroSMS" }

func (h *heroSMS) Acquire(ctx context.Context) (smsActivation, error) {
	countries := uniqueStrings(strings.Split(h.config.HeroCountries, ","))
	if len(countries) == 0 {
		return smsActivation{}, fatalErr("phone", "sms_country_missing", "HeroSMS 国家队列为空")
	}
	var lastErr error
	for _, country := range countries {
		params := url.Values{}
		params.Set("action", "getNumber")
		params.Set("service", firstNonEmpty(h.config.HeroService, "dr"))
		params.Set("country", country)
		if price := trimSpace(h.config.HeroMaxPrice); price != "" {
			params.Set("maxPrice", price)
		}
		text, errCall := h.call(ctx, params)
		if errCall != nil {
			if isFatalSMS(errCall) {
				return smsActivation{}, errCall
			}
			lastErr = errCall
			continue
		}
		activation, ok := parseHeroActivation(text)
		if !ok {
			lastErr = stageErr("phone", "sms_bad_response", "HeroSMS 取号响应格式无效", true)
			continue
		}
		return activation, nil
	}
	if lastErr == nil {
		lastErr = stageErr("phone", "sms_no_numbers", "HeroSMS 没有可用号码", true)
	}
	return smsActivation{}, lastErr
}

func (h *heroSMS) Poll(ctx context.Context, activationID string) (string, error) {
	params := url.Values{}
	params.Set("action", "getStatus")
	params.Set("id", activationID)
	text, errCall := h.call(ctx, params)
	if errCall != nil {
		return "", errCall
	}
	if strings.HasPrefix(text, "STATUS_OK:") {
		return trimSpace(strings.TrimPrefix(text, "STATUS_OK:")), nil
	}
	if strings.Contains(text, "STATUS_CANCEL") {
		return "", fatalErr("phone", "sms_cancelled", "接码激活已被平台取消")
	}
	return "", nil
}

func (h *heroSMS) Sent(ctx context.Context, activationID string) {
	h.setStatus(ctx, activationID, "1")
}

func (h *heroSMS) Complete(ctx context.Context, activationID string) {
	h.setStatus(ctx, activationID, "6")
}

func (h *heroSMS) Cancel(ctx context.Context, activationID string) {
	if h.config.CancelMinDelay > 0 {
		timer := time.NewTimer(time.Duration(h.config.CancelMinDelay) * time.Second)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
	h.setStatus(ctx, activationID, "8")
}

func (h *heroSMS) setStatus(ctx context.Context, activationID, status string) {
	params := url.Values{}
	params.Set("action", "setStatus")
	params.Set("status", status)
	params.Set("id", activationID)
	_, _ = h.call(ctx, params)
}

func (h *heroSMS) call(ctx context.Context, params url.Values) (string, error) {
	params.Set("api_key", h.config.HeroAPIKey)
	base := firstNonEmpty(h.config.HeroBaseURL, defaultConfig().HeroBaseURL)
	request, errRequest := http.NewRequestWithContext(ctx, http.MethodGet, base+"?"+params.Encode(), nil)
	if errRequest != nil {
		return "", stageErr("phone", "sms_request", "创建 HeroSMS 请求失败", true)
	}
	request.Header.Set("Accept", "application/json, text/plain, */*")
	request.Header.Set("User-Agent", firstNonEmpty(h.config.UserAgent, defaultConfig().UserAgent))
	resp, errDo := h.client.Do(request)
	if errDo != nil {
		return "", stageErr("phone", "sms_network", "HeroSMS 网络错误："+errDo.Error(), true)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	text := trimSpace(string(raw))
	if resp.StatusCode == 401 {
		return "", fatalErr("phone", "sms_bad_key", "HeroSMS API Key 无效")
	}
	if resp.StatusCode == 402 {
		return "", fatalErr("phone", "sms_no_balance", "HeroSMS 余额不足")
	}
	if resp.StatusCode >= 500 {
		return "", stageErr("phone", "sms_transient", fmt.Sprintf("HeroSMS HTTP %d", resp.StatusCode), true)
	}
	if resp.StatusCode >= 400 {
		return "", stageErr("phone", "sms_http", fmt.Sprintf("HeroSMS HTTP %d", resp.StatusCode), false)
	}
	payload := decodeMap(raw)
	if data, ok := payload["data"].(map[string]any); ok {
		payload = data
	}
	errorTitle := firstNonEmpty(stringValue(payload["title"]), stringValue(payload["error"]), stringValue(payload["errorCode"]))
	if errorTitle == "" {
		for _, token := range []string{
			"BAD_KEY", "INVALID_KEY", "WRONG_KEY", "NO_BALANCE", "NOT_ENOUGH_BALANCE",
			"NO_NUMBERS", "BAD_ACTION", "BAD_SERVICE", "BAD_STATUS", "NO_ACTIVATION",
			"WRONG_MAX_PRICE", "SERVICE_UNAVAILABLE_REGION",
		} {
			if strings.Contains(strings.ToUpper(text), token) {
				errorTitle = token
				break
			}
		}
	}
	if errorTitle != "" {
		return "", heroError(errorTitle)
	}
	if action := params.Get("action"); action == "getNumber" || action == "getNumberV2" {
		if activation, ok := parseHeroActivationFromMap(payload); ok {
			return "ACCESS_NUMBER:" + activation.ID + ":" + activation.Phone, nil
		}
	}
	if action := params.Get("action"); action == "getStatus" || action == "getStatusV2" {
		code := firstNonEmpty(stringValue(payload["code"]), stringValue(payload["smsCode"]), stringValue(payload["sms_code"]))
		if code != "" {
			return "STATUS_OK:" + code, nil
		}
	}
	return text, nil
}

func parseHeroActivation(text string) (smsActivation, bool) {
	if strings.HasPrefix(text, "ACCESS_NUMBER:") {
		parts := strings.SplitN(text, ":", 3)
		if len(parts) == 3 && trimSpace(parts[1]) != "" {
			phone := digitsOnly(parts[2])
			if len(phone) >= 7 {
				return smsActivation{ID: trimSpace(parts[1]), Phone: phone}, true
			}
		}
	}
	return parseHeroActivationFromMap(decodeMap([]byte(text)))
}

func parseHeroActivationFromMap(payload map[string]any) (smsActivation, bool) {
	id := firstNonEmpty(stringValue(payload["activationId"]), stringValue(payload["activation_id"]), stringValue(payload["id"]))
	phone := digitsOnly(firstNonEmpty(stringValue(payload["phoneNumber"]), stringValue(payload["phone_number"]), stringValue(payload["phone"])))
	if id == "" || len(phone) < 7 {
		return smsActivation{}, false
	}
	return smsActivation{ID: id, Phone: phone}, true
}

func heroError(title string) error {
	title = strings.ToUpper(trimSpace(title))
	switch title {
	case "BAD_KEY", "INVALID_KEY", "WRONG_KEY":
		return fatalErr("phone", "sms_bad_key", "HeroSMS API Key 无效")
	case "NO_BALANCE", "NOT_ENOUGH_BALANCE":
		return fatalErr("phone", "sms_no_balance", "HeroSMS 余额不足")
	case "NO_NUMBERS":
		return stageErr("phone", "sms_no_numbers", "HeroSMS 当前国家/价格无可用号码", true)
	case "NO_ACTIVATION":
		return stageErr("phone", "sms_no_activation", "HeroSMS 激活不存在或已过期", true)
	case "WRONG_MAX_PRICE":
		return stageErr("phone", "sms_price", "HeroSMS 最高价格设置无效", false)
	case "SERVICE_UNAVAILABLE_REGION":
		return stageErr("phone", "sms_region", "HeroSMS 当前出口地区受限", true)
	default:
		return stageErr("phone", "sms_error", "HeroSMS "+title, true)
	}
}

type genericSMS struct {
	config Config
	client *http.Client
}

func (g *genericSMS) Name() string { return "Generic" }

func (g *genericSMS) Acquire(ctx context.Context) (smsActivation, error) {
	payload, raw, errCall := g.request(ctx, g.config.GenericAcquireURL, g.config.GenericAcquireBody, nil)
	if errCall != nil {
		return smsActivation{}, errCall
	}
	id := firstNonEmpty(jsonPath(payload, g.config.GenericIDPath), extractIDFromText(raw))
	phone := digitsOnly(firstNonEmpty(jsonPath(payload, g.config.GenericPhonePath), extractPhoneFromText(raw)))
	if id == "" || len(phone) < 7 {
		return smsActivation{}, stageErr("phone", "sms_bad_response", "通用接码取号响应缺少 id/phone", true)
	}
	return smsActivation{ID: id, Phone: phone}, nil
}

func (g *genericSMS) Poll(ctx context.Context, activationID string) (string, error) {
	payload, raw, errCall := g.request(ctx, g.config.GenericPollURL, g.config.GenericPollBody, map[string]string{
		"activation_id": activationID,
		"id":            activationID,
	})
	if errCall != nil {
		return "", errCall
	}
	code := firstNonEmpty(jsonPath(payload, g.config.GenericCodePath), extractCodeFromText(raw))
	status := stringsLower(jsonPath(payload, g.config.GenericStatusPath))
	if code != "" {
		return code, nil
	}
	if status != "" && (strings.Contains(status, "cancel") || strings.Contains(status, "fail") || strings.Contains(status, "error")) {
		return "", fatalErr("phone", "sms_cancelled", "通用接码激活状态异常："+status)
	}
	return "", nil
}

func (g *genericSMS) Sent(ctx context.Context, activationID string) {
	_ = ctx
	_ = activationID
}

func (g *genericSMS) Complete(ctx context.Context, activationID string) {
	if trimSpace(g.config.GenericCompleteURL) == "" {
		return
	}
	_, _, _ = g.request(ctx, g.config.GenericCompleteURL, "", map[string]string{
		"activation_id": activationID,
		"id":            activationID,
	})
}

func (g *genericSMS) Cancel(ctx context.Context, activationID string) {
	if trimSpace(g.config.GenericCancelURL) == "" {
		return
	}
	_, _, _ = g.request(ctx, g.config.GenericCancelURL, "", map[string]string{
		"activation_id": activationID,
		"id":            activationID,
	})
}

func (g *genericSMS) request(ctx context.Context, template, bodyTemplate string, values map[string]string) (map[string]any, string, error) {
	replacements := map[string]string{
		"api_key": g.config.HeroAPIKey,
		"service": firstNonEmpty(g.config.HeroService, "dr"),
		"country": firstNonEmpty(strings.Split(g.config.HeroCountries, ",")...),
	}
	for key, value := range values {
		replacements[key] = value
	}
	target := renderTemplate(template, replacements)
	bodyText := renderTemplate(bodyTemplate, replacements)
	method := strings.ToUpper(firstNonEmpty(g.config.GenericMethod, "GET"))
	request, errRequest := http.NewRequestWithContext(ctx, method, target, bytes.NewBufferString(bodyText))
	if errRequest != nil {
		return nil, "", stageErr("phone", "generic_request", "创建通用接码请求失败", true)
	}
	request.Header.Set("Accept", "application/json, text/plain, */*")
	request.Header.Set("User-Agent", firstNonEmpty(g.config.UserAgent, defaultConfig().UserAgent))
	if strings.HasPrefix(trimSpace(bodyTemplate), "{") || strings.HasPrefix(trimSpace(bodyTemplate), "[") {
		request.Header.Set("Content-Type", "application/json")
	}
	if headersRaw := trimSpace(g.config.GenericHeaders); headersRaw != "" {
		var headers map[string]string
		if json.Unmarshal([]byte(renderTemplate(headersRaw, replacements)), &headers) == nil {
			for key, value := range headers {
				request.Header.Set(key, value)
			}
		}
	}
	resp, errDo := g.client.Do(request)
	if errDo != nil {
		return nil, "", stageErr("phone", "generic_network", "通用接码网络错误："+errDo.Error(), true)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	text := trimSpace(string(raw))
	if resp.StatusCode >= 500 || resp.StatusCode == 429 {
		return nil, text, stageErr("phone", "generic_transient", fmt.Sprintf("通用接码 HTTP %d", resp.StatusCode), true)
	}
	if resp.StatusCode >= 400 {
		return nil, text, fatalErr("phone", "generic_http", fmt.Sprintf("通用接码 HTTP %d：%s", resp.StatusCode, truncate(text, 160)))
	}
	payload := decodeMap(raw)
	if errValue := stringValue(payload["error"]); errValue != "" {
		return nil, text, stageErr("phone", "generic_error", truncate(errValue, 200), true)
	}
	if ok, exists := payload["ok"].(bool); exists && !ok {
		return nil, text, stageErr("phone", "generic_error", "通用接码返回 ok=false", true)
	}
	return payload, text, nil
}

func (m *Manager) verifyPhone(ctx context.Context, sess *oauthSession, account *Account, config Config, reporter stageReporter) (string, string, error) {
	provider, errProvider := newSMSProvider(config)
	if errProvider != nil {
		return "", "", errProvider
	}
	attempts := config.PhoneAttempts
	if attempts < 1 {
		attempts = 10
	}
	var lastErr error
	for attempt := 1; attempt <= attempts; attempt++ {
		if ctx.Err() != nil {
			return "", "", ctx.Err()
		}
		activation, errAcquire := provider.Acquire(ctx)
		if errAcquire != nil {
			lastErr = errAcquire
			if isFatalSMS(errAcquire) {
				return "", "", errAcquire
			}
			reporter.Check("phone", "running", fmt.Sprintf("第 %d/%d 次取号失败，稍后重试", attempt, attempts))
			sleepContext(ctx, 3*time.Second)
			continue
		}
		masked := maskPhone(activation.Phone)
		reporter.Check("phone", "running", fmt.Sprintf("%s 尝试 %d/%d", masked, attempt, attempts))
		sendBody, _ := json.Marshal(map[string]string{
			"phone_number": "+" + activation.Phone,
			"channel":      "sms",
		})
		sendResp, errSend := sess.do(ctx, http.MethodPost,
			"https://auth.openai.com/api/accounts/add-phone/send",
			authJSONHeaders("https://auth.openai.com/add-phone", "", ""),
			sendBody, false)
		if errSend != nil {
			provider.Cancel(ctx, activation.ID)
			lastErr = stageErr("phone", "send_network", "发送短信失败："+errSend.Error(), true)
			continue
		}
		reason := phoneFailureReason(string(sendResp.Body), sendResp.StatusCode)
		if sendResp.StatusCode != http.StatusOK && sendResp.StatusCode != http.StatusNoContent || reason != "" {
			provider.Cancel(ctx, activation.ID)
			detail := truncate(redactText(string(sendResp.Body)), 240)
			lastErr = stageErr("phone", "send_rejected", fmt.Sprintf("OpenAI 未接受号码：%s HTTP %d %s", firstNonEmpty(reason, "unknown"), sendResp.StatusCode, detail), reason == "send_limited" || sendResp.StatusCode >= 500)
			if reason == "session_expired" {
				return "", "", stageErr("phone", "session_expired", "登录会话已失效，需要重新走完整登录流程："+detail, true)
			}
			if reason == "send_limited" {
				return "", "", lastErr
			}
			sleepContext(ctx, 2*time.Second)
			continue
		}
		provider.Sent(ctx, activation.ID)

		code, errPoll := pollSMSCode(ctx, provider, activation.ID, config, reporter)
		if errPoll != nil {
			provider.Cancel(ctx, activation.ID)
			lastErr = errPoll
			continue
		}
		validateBody, _ := json.Marshal(map[string]string{"code": code})
		validateResp, errValidate := sess.do(ctx, http.MethodPost,
			"https://auth.openai.com/api/accounts/phone-otp/validate",
			authJSONHeaders("https://auth.openai.com/phone-verification", "", ""),
			validateBody, false)
		if errValidate != nil {
			provider.Cancel(ctx, activation.ID)
			lastErr = stageErr("phone", "validate_network", "短信验证码提交失败："+errValidate.Error(), true)
			continue
		}
		if validateResp.StatusCode != http.StatusOK {
			provider.Cancel(ctx, activation.ID)
			codeValue, message := responseError(validateResp)
			lastErr = stageErr("phone", "code_rejected", fmt.Sprintf("短信验证码被拒绝：%s HTTP %d %s", firstNonEmpty(message, codeValue), validateResp.StatusCode, codeValue), validateResp.StatusCode == 429 || validateResp.StatusCode >= 500)
			continue
		}
		provider.Complete(ctx, activation.ID)
		reporter.Check("phone", "running", masked+" 验证通过")
		callback := ""
		if next := redirectOrJSONURL(validateResp); next != "" {
			if advanced, _, errAdvance := advanceAfterAuth(ctx, sess, validateResp); errAdvance == nil {
				callback = advanced
			}
		}
		return masked, callback, nil
	}
	if lastErr == nil {
		lastErr = stageErr("phone", "sms_exhausted", fmt.Sprintf("接码尝试 %d 次仍失败", attempts), true)
	}
	if typed, ok := lastErr.(*StageError); ok && typed.Fatal {
		return "", "", stageErr("phone", "sms_exhausted", fmt.Sprintf("接码尝试 %d 次仍失败：%s", attempts, typed.Message), true)
	}
	return "", "", lastErr
}

func pollSMSCode(ctx context.Context, provider smsProvider, activationID string, config Config, reporter stageReporter) (string, error) {
	deadline := time.Now().Add(time.Duration(config.CodeWait) * time.Second)
	interval := time.Duration(config.PollInterval) * time.Second
	if interval < time.Second {
		interval = 5 * time.Second
	}
	start := time.Now()
	for time.Now().Before(deadline) {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		code, errPoll := provider.Poll(ctx, activationID)
		if errPoll != nil {
			return "", errPoll
		}
		if code != "" {
			return code, nil
		}
		reporter.Check("phone", "running", fmt.Sprintf("等待短信 %ds/%ds", int(time.Since(start).Seconds()), config.CodeWait))
		sleepContext(ctx, interval)
	}
	return "", stageErr("phone", "sms_timeout", fmt.Sprintf("%d 秒内未收到短信，换号重试", config.CodeWait), true)
}

func phoneFailureReason(text string, status int) string {
	lower := stringsLower(text)
	switch {
	case strings.Contains(lower, "whatsapp"):
		return "whatsapp_channel"
	case strings.Contains(lower, "invalid phone") || strings.Contains(lower, "phone number is not valid") || strings.Contains(lower, "invalid_number"):
		return "invalid_phone"
	case strings.Contains(lower, "too many") || strings.Contains(lower, "rate limit") || strings.Contains(lower, "throttle"):
		return "send_limited"
	case strings.Contains(lower, "already") || strings.Contains(lower, "used too many") || strings.Contains(lower, "maximum"):
		return "phone_used"
	case strings.Contains(lower, "fraud") || strings.Contains(lower, "suspicious"):
		return "risk_rejected"
	case strings.Contains(lower, "unsupported") || strings.Contains(lower, "not supported") || strings.Contains(lower, "not available"):
		return "phone_unsupported"
	case strings.Contains(lower, "invalid_state") || strings.Contains(lower, "session is no longer valid") || strings.Contains(lower, "sign-in session"):
		return "session_expired"
	case strings.Contains(lower, "cannot send") || strings.Contains(lower, "unable to send") || strings.Contains(lower, "failed to send"):
		return "delivery_refused"
	case status >= 500:
		return "server_error"
	case status >= 400:
		return "send_rejected"
	default:
		return ""
	}
}

func isFatalSMS(err error) bool {
	if typed, ok := err.(*StageError); ok {
		return typed.Fatal
	}
	return false
}

func sleepContext(ctx context.Context, duration time.Duration) {
	timer := time.NewTimer(duration)
	defer timer.Stop()
	select {
	case <-ctx.Done():
	case <-timer.C:
	}
}

func digitsOnly(value string) string {
	builder := strings.Builder{}
	for _, char := range value {
		if char >= '0' && char <= '9' {
			builder.WriteRune(char)
		}
	}
	return builder.String()
}

func stringValue(value any) string {
	switch typed := value.(type) {
	case string:
		return trimSpace(typed)
	case float64:
		return strconv.FormatFloat(typed, 'f', -1, 64)
	case int:
		return strconv.Itoa(typed)
	case json.Number:
		return typed.String()
	default:
		return ""
	}
}

func jsonPath(payload map[string]any, path string) string {
	path = trimSpace(path)
	if path == "" {
		return ""
	}
	var current any = payload
	for _, segment := range strings.Split(path, ".") {
		segment = trimSpace(segment)
		if segment == "" {
			continue
		}
		mapValue, ok := current.(map[string]any)
		if !ok {
			return ""
		}
		current = mapValue[segment]
	}
	return stringValue(current)
}

func renderTemplate(template string, values map[string]string) string {
	out := template
	for key, value := range values {
		out = strings.ReplaceAll(out, "{{"+key+"}}", value)
		out = strings.ReplaceAll(out, "{"+key+"}", value)
	}
	return out
}

var (
	reDigits = regexp.MustCompile(`\d{4,8}`)
	reAnyID  = regexp.MustCompile(`(?i)"(?:id|activation_id|activationId)"\s*:\s*"?([A-Za-z0-9_\-]{3,})`)
)

func extractCodeFromText(text string) string {
	if matches := reDigits.FindAllString(text, -1); len(matches) > 0 {
		return matches[len(matches)-1]
	}
	return ""
}

func extractPhoneFromText(text string) string {
	if matches := regexp.MustCompile(`(?i)"?(?:phone|phone_number|phoneNumber)"?\s*[:=]\s*"?(\+?\d{7,15})`).FindStringSubmatch(text); len(matches) > 1 {
		return matches[1]
	}
	return ""
}

func extractIDFromText(text string) string {
	if matches := reAnyID.FindStringSubmatch(text); len(matches) > 1 {
		return matches[1]
	}
	return ""
}
