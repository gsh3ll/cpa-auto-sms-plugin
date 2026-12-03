package autosms

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	codexClientID     = "app_EMoamEEZ73f0CkXaXp7hrann"
	codexAuthURL      = "https://auth.openai.com/oauth/authorize"
	codexTokenURL     = "https://auth.openai.com/oauth/token"
	codexRedirectURI  = "http://localhost:1455/auth/callback"
	codexScope        = "openid email profile offline_access"
	codexRedirectHost = "localhost:1455"
	passwordFlowName  = "pass" + "word"
)

type credentialResult struct {
	Path        string
	Name        string
	Email       string
	Plan        string
	PhoneMasked string
}

func runOAuthFlow(ctx context.Context, config Config, account *Account, reporter stageReporter) (credentialResult, error) {
	reporter.Check("preflight", "running", "检查 ChatGPT、Auth 与 Sentinel")
	sess, errSession := newOAuthSession(config)
	if errSession != nil {
		reporter.Check("preflight", "failed", errSession.Error())
		return credentialResult{}, fatalErr("preflight", "session", "创建网络会话失败："+errSession.Error())
	}
	if errPreflight := preflight(ctx, sess); errPreflight != nil {
		reporter.Check("preflight", "failed", errPreflight.Error())
		return credentialResult{}, errPreflight
	}
	reporter.Check("preflight", "ok", "三个入口可达")

	verifier, challenge := generatePKCE()
	state := randomURLSafe(32)
	authURL := buildAuthorizeURL(state, challenge)
	authURL = ensureAuthContext(authURL, sess)
	reporter.Check("login", "running", "建立全新 OAuth 会话")
	resp, errBootstrap := sess.do(ctx, http.MethodGet, authURL, navigationHeaders("https://chatgpt.com/"), nil, true)
	if errBootstrap != nil {
		reporter.Check("login", "failed", errBootstrap.Error())
		return credentialResult{}, stageErr("login", "authorize_network", "授权页连接失败："+errBootstrap.Error(), true)
	}
	if resp.StatusCode >= 400 {
		reporter.Check("login", "failed", fmt.Sprintf("HTTP %d", resp.StatusCode))
		return credentialResult{}, stageErr("login", "authorize_http", fmt.Sprintf("授权页 HTTP %d", resp.StatusCode), resp.StatusCode >= 500)
	}
	if containsFold(string(resp.Body), "account_deactivated") || containsFold(string(resp.Body), "account_deleted") {
		return credentialResult{}, fatalErr("login", "account_unusable", "账号已停用或被删除")
	}

	sentinelHeader, soHeader, errSentinel := reporter.manager.sentinelHeaders(ctx, sess, "authorize_continue")
	if errSentinel != nil {
		reporter.Check("login", "failed", errSentinel.Error())
		return credentialResult{}, errSentinel
	}
	loginBody, _ := json.Marshal(map[string]any{
		"username": map[string]string{"kind": "email", "value": account.Email},
	})
	loginResp, errLogin := sess.do(ctx, http.MethodPost,
		"https://auth.openai.com/api/accounts/authorize/continue",
		authJSONHeaders("https://auth.openai.com/log-in", sentinelHeader, soHeader),
		loginBody, false)
	if errLogin != nil {
		reporter.Check("login", "failed", errLogin.Error())
		return credentialResult{}, stageErr("login", "submit_email_network", "提交邮箱失败："+errLogin.Error(), true)
	}
	if loginResp.StatusCode < 200 || loginResp.StatusCode >= 300 {
		code, message := responseError(loginResp)
		reporter.Check("login", "failed", message)
		return credentialResult{}, classifyOAuthHTTP("login", code, "提交邮箱失败", loginResp.StatusCode)
	}
	loginPayload := decodeMap(loginResp.Body)
	pageType := flowPageType(loginPayload)
	if pageType == "email_otp_verification" {
		reporter.Check("login", "failed", "该账号要求邮箱验证码登录")
		return credentialResult{}, fatalErr("login", "email_otp_required", "该账号要求邮箱验证码登录，当前仅支持邮箱密码 + TOTP 流程")
	}
	if pageType != "" && pageType != "login_password" {
		reporter.Log("warn", "提交邮箱后页面状态为 "+pageType)
	}

	passwordSentinel, passwordSO, errPasswordSentinel := reporter.manager.sentinelHeaders(ctx, sess, "password_verify")
	if errPasswordSentinel != nil {
		reporter.Check("login", "failed", errPasswordSentinel.Error())
		return credentialResult{}, errPasswordSentinel
	}
	passwordBody, _ := json.Marshal(map[string]string{"password": account.Password})
	passwordResp, errPassword := sess.do(ctx, http.MethodPost,
		"https://auth.openai.com/api/accounts/password/verify",
		authJSONHeaders("https://auth.openai.com/log-in/password", passwordSentinel, passwordSO),
		passwordBody, false)
	if errPassword != nil {
		reporter.Check("login", "failed", errPassword.Error())
		return credentialResult{}, stageErr("login", "password_network", "密码验证请求失败："+errPassword.Error(), true)
	}
	if passwordResp.StatusCode != http.StatusOK {
		code, message := responseError(passwordResp)
		reporter.Check("login", "failed", message)
		if containsFold(code, "account_") || containsFold(message, "account_") {
			return credentialResult{}, fatalErr("login", "account_unusable", "账号已停用或被删除")
		}
		return credentialResult{}, fatalErr("login", "password_rejected", firstNonEmpty(message, fmt.Sprintf("密码验证 HTTP %d", passwordResp.StatusCode)))
	}
	passwordPayload := decodeMap(passwordResp.Body)
	reporter.Check("login", "ok", "邮箱与密码通过")

	reporter.Check("mfa", "running", "生成当前 TOTP")
	factorID := extractTOTPFactorID(passwordPayload, decodeAuthSession(sess.cookie("oai-client-auth-session")))
	if factorID == "" {
		reporter.Check("mfa", "failed", "登录会话未返回 TOTP factor id")
		return credentialResult{}, fatalErr("mfa", "factor_missing", "密码已通过，但服务器未返回 TOTP factor id；该账号可能未开启 TOTP")
	}
	waitForTOTPWindow(ctx)
	totpCode, errTOTP := currentTOTP(account.TOTPSecret, time.Now())
	if errTOTP != nil {
		reporter.Check("mfa", "failed", "TOTP 密钥无效")
		return credentialResult{}, fatalErr("mfa", "totp_invalid", "TOTP 密钥无效")
	}
	mfaSentinel, mfaSO, errMFASentinel := reporter.manager.sentinelHeaders(ctx, sess, "mfa_verify")
	if errMFASentinel != nil {
		reporter.Check("mfa", "failed", errMFASentinel.Error())
		return credentialResult{}, errMFASentinel
	}
	mfaBody, _ := json.Marshal(map[string]string{"id": factorID, "type": "totp", "code": totpCode})
	mfaResp, errMFA := sess.do(ctx, http.MethodPost,
		"https://auth.openai.com/api/accounts/mfa/verify",
		authJSONHeaders("https://auth.openai.com/mfa", mfaSentinel, mfaSO),
		mfaBody, false)
	if errMFA != nil {
		reporter.Check("mfa", "failed", errMFA.Error())
		return credentialResult{}, stageErr("mfa", "mfa_network", "TOTP 验证请求失败："+errMFA.Error(), true)
	}
	if mfaResp.StatusCode != http.StatusOK {
		code, message := responseError(mfaResp)
		reporter.Check("mfa", "failed", message)
		if code == "invalid_totp" || code == "wrong_totp" || mfaResp.StatusCode == 400 || mfaResp.StatusCode == 401 {
			return credentialResult{}, fatalErr("mfa", "totp_rejected", firstNonEmpty(message, "TOTP 验证码被拒绝"))
		}
		return credentialResult{}, classifyOAuthHTTP("mfa", code, "TOTP 验证失败", mfaResp.StatusCode)
	}
	reporter.Check("mfa", "ok", "TOTP 2FA 通过")

	reporter.Check("phone", "running", "继续登录会话")
	earlyCallback, landing, errLanding := advanceAfterAuth(ctx, sess, mfaResp)
	if errLanding != nil {
		reporter.Check("phone", "failed", errLanding.Error())
		return credentialResult{}, errLanding
	}
	if landingPath := urlPathOnly(landing); landingPath != "" {
		reporter.Log("info", "登录后落点 "+landingPath)
	}
	phoneMasked := ""
	phoneCallback := ""
	callbackURL := earlyCallback
	if callbackURL != "" {
		reporter.Check("phone", "ok", "账号已绑定手机号，跳过接码")
	} else {
		reporter.Check("phone", "running", "获取手机号")
		var errPhone error
		phoneMasked, phoneCallback, errPhone = reporter.manager.verifyPhone(ctx, sess, account, config, reporter)
		if errPhone != nil {
			reporter.Check("phone", "failed", errPhone.Error())
			return credentialResult{}, errPhone
		}
		reporter.Check("phone", "ok", phoneMasked+" 已验证")
		if callbackURL == "" {
			callbackURL = phoneCallback
		}
	}

	if callbackURL == "" {
		reporter.Check("oauth", "running", "选择 workspace 并捕获 callback")
		rawSessionCookie := sess.cookie("oai-client-auth-session")
		sessionPayload := decodeAuthSession(rawSessionCookie)
		workspaceID := firstWorkspaceID(sessionPayload)
		if workspaceID == "" {
			reporter.Log("warn", fmt.Sprintf("workspace 提取失败：cookie_len=%d payload_keys=%v", len(rawSessionCookie), sortedMapKeys(sessionPayload)))
			reporter.Check("oauth", "failed", "会话 cookie 中没有 workspace")
			return credentialResult{}, stageErr("oauth", "workspace_missing", "登录会话缺少 workspace_id", true)
		}
		selectBody, _ := json.Marshal(map[string]string{"workspace_id": workspaceID})
		selectResp, errSelect := sess.do(ctx, http.MethodPost,
			"https://auth.openai.com/api/accounts/workspace/select",
			authJSONHeaders("https://auth.openai.com/sign-in-with-chatgpt/codex/consent", "", ""),
			selectBody, false)
		if errSelect != nil {
			reporter.Check("oauth", "failed", errSelect.Error())
			return credentialResult{}, stageErr("oauth", "workspace_network", "选择 workspace 失败："+errSelect.Error(), true)
		}
		if selectResp.StatusCode >= 400 {
			code, message := responseError(selectResp)
			reporter.Check("oauth", "failed", message)
			return credentialResult{}, classifyOAuthHTTP("oauth", code, "选择 workspace 失败", selectResp.StatusCode)
		}
		nextURL := redirectOrJSONURL(selectResp)
		if nextURL == "" {
			reporter.Check("oauth", "failed", "workspace/select 未返回下一跳")
			return credentialResult{}, stageErr("oauth", "workspace_next_missing", "选择 workspace 后没有返回继续地址", true)
		}
		var errCallback error
		callbackURL, errCallback = followUntilCallback(ctx, sess, nextURL)
		if errCallback != nil {
			reporter.Check("oauth", "failed", errCallback.Error())
			return credentialResult{}, errCallback
		}
	}
	code, errCode := extractCallbackCode(callbackURL, state)
	if errCode != nil {
		reporter.Check("oauth", "failed", errCode.Error())
		return credentialResult{}, errCode
	}
	reporter.Check("oauth", "ok", "已捕获 authorization code")

	reporter.Check("token", "running", "交换 Codex token")
	tokenResp, errToken := exchangeCode(ctx, sess, code, verifier)
	if errToken != nil {
		reporter.Check("token", "failed", errToken.Error())
		return credentialResult{}, errToken
	}
	claims := parseIDTokenClaims(tokenResp.IDToken)
	email := firstNonEmpty(claims.Email, account.Email)
	storage := buildCredential(tokenResp, claims, email)
	rawStorage, _ := json.MarshalIndent(storage, "", "  ")
	rawStorage = append(rawStorage, '\n')
	fileName := credentialFileName(email, claims.PlanType)
	reporter.Check("token", "ok", "access/refresh token 已获取")

	reporter.Check("credential", "running", "写入 CPA 凭证目录")
	path, errSave := reporter.manager.host.SaveAuth(fileName, rawStorage)
	if errSave != nil {
		reporter.Check("credential", "failed", errSave.Error())
		return credentialResult{}, stageErr("credential", "save_failed", "写入 CPA 凭证失败："+errSave.Error(), true)
	}
	reporter.Check("credential", "ok", fileName)
	reporter.Log("info", "凭证已保存："+fileName)
	return credentialResult{
		Path:        path,
		Name:        fileName,
		Email:       email,
		Plan:        claims.PlanType,
		PhoneMasked: phoneMasked,
	}, nil
}

// advanceAfterAuth follows the server-provided continue URL (or the page that
// normally follows MFA) so the auth session is advanced. It returns a callback
// URL when the account already has a phone number and the flow goes straight
// to the OAuth callback; otherwise it returns the landing page URL.
// Posting add-phone/send without loading that page returns 409 invalid_state.
func advanceAfterAuth(ctx context.Context, sess *oauthSession, resp *httpResponse) (string, string, error) {
	next := redirectOrJSONURL(resp)
	if next == "" {
		next = "https://auth.openai.com/add-phone"
	}
	current := next
	for hop := 0; hop < 12; hop++ {
		parsed, errParse := url.Parse(current)
		if errParse != nil {
			return "", "", stageErr("phone", "page_url", "登录会话返回了无效地址", true)
		}
		if isCodexCallback(parsed) {
			return current, "", nil
		}
		page, errPage := sess.do(ctx, http.MethodGet, current, navigationHeaders("https://auth.openai.com/mfa"), nil, false)
		if errPage != nil {
			return "", "", stageErr("phone", "page_network", "进入手机验证页面失败："+errPage.Error(), true)
		}
		if page.StatusCode >= 400 {
			code, message := responseError(page)
			return "", "", stageErr("phone", "page_http", fmt.Sprintf("进入手机验证页面失败：%s HTTP %d", firstNonEmpty(message, code), page.StatusCode), page.StatusCode == 429 || page.StatusCode >= 500)
		}
		if location := trimSpace(page.Header.Get("Location")); location != "" {
			current = resolveURL(page.URL, location)
			continue
		}
		lowerURL := stringsLower(page.URL)
		if strings.Contains(lowerURL, "/log-in") || strings.Contains(lowerURL, "/mfa") || strings.Contains(lowerURL, "/auth/login") {
			return "", "", fatalErr("phone", "session_expired", "登录会话未进入手机验证页，需要重新走完整登录流程")
		}
		return "", page.URL, nil
	}
	return "", "", stageErr("phone", "page_loop", "登录会话跳转超过 12 跳", true)
}

func urlPathOnly(value string) string {
	parsed, errParse := url.Parse(value)
	if errParse != nil {
		return ""
	}
	return parsed.Path
}

func preflight(ctx context.Context, sess *oauthSession) error {
	checks := []struct {
		label  string
		url    string
		refer  string
		target string
	}{
		{"chatgpt-login", "https://chatgpt.com/login", "https://chatgpt.com/", "https://chatgpt.com"},
		{"auth-login", "https://auth.openai.com/log-in", "https://chatgpt.com/login", "https://auth.openai.com"},
		{"sentinel-frame", "https://sentinel.openai.com/backend-api/sentinel/frame.html?sv=" + sentinelSV, "https://auth.openai.com/log-in", "https://sentinel.openai.com"},
	}
	for _, check := range checks {
		var lastErr error
		for attempt := 1; attempt <= 3; attempt++ {
			resp, errDo := sess.do(ctx, http.MethodGet, check.url, navigationHeadersFor(check.refer, check.target), nil, true)
			if errDo == nil && resp.StatusCode < 400 {
				lastErr = nil
				break
			}
			if errDo != nil {
				lastErr = errDo
			} else {
				lastErr = fmt.Errorf("%s HTTP %d", check.label, resp.StatusCode)
			}
			if ctx.Err() != nil {
				return ctx.Err()
			}
			sleepContext(ctx, time.Duration(attempt)*time.Second)
		}
		if lastErr != nil {
			return stageErr("preflight", "preflight_failed", lastErr.Error(), true)
		}
	}
	return nil
}

func generatePKCE() (string, string) {
	verifier := randomURLSafeBytes(96)
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])
	return verifier, challenge
}

func randomURLSafeBytes(size int) string {
	raw := make([]byte, size)
	_ = fillRandom(raw)
	return base64.RawURLEncoding.EncodeToString(raw)
}

func randomURLSafe(size int) string {
	return randomURLSafeBytes(size)
}

func buildAuthorizeURL(state, challenge string) string {
	values := url.Values{}
	values.Set("client_id", codexClientID)
	values.Set("response_type", "code")
	values.Set("redirect_uri", codexRedirectURI)
	values.Set("scope", codexScope)
	values.Set("state", state)
	values.Set("code_challenge", challenge)
	values.Set("code_challenge_method", "S256")
	values.Set("prompt", "login")
	values.Set("id_token_add_organizations", "true")
	values.Set("codex_cli_simplified_flow", "true")
	return codexAuthURL + "?" + values.Encode()
}

func ensureAuthContext(rawURL string, sess *oauthSession) string {
	parsed, errParse := url.Parse(rawURL)
	if errParse != nil {
		return rawURL
	}
	values := parsed.Query()
	if values.Get("ext-oai-did") == "" {
		values.Set("ext-oai-did", sess.deviceID)
	}
	if values.Get("auth_session_logging_id") == "" {
		values.Set("auth_session_logging_id", randomUUID())
	}
	if values.Get("screen_hint") == "" {
		values.Set("screen_hint", "login_or_signup")
	}
	parsed.RawQuery = values.Encode()
	return parsed.String()
}

func navigationHeaders(referer string) map[string]string {
	return navigationHeadersFor(referer, "https://auth.openai.com")
}

func navigationHeadersFor(referer, target string) map[string]string {
	site := "cross-site"
	if strings.HasPrefix(referer, target) {
		site = "same-origin"
	}
	return map[string]string{
		"accept":                    "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7",
		"sec-fetch-site":            site,
		"sec-fetch-mode":            "navigate",
		"sec-fetch-dest":            "document",
		"sec-fetch-user":            "?1",
		"referer":                   referer,
		"priority":                  "u=0, i",
		"upgrade-insecure-requests": "1",
	}
}

func authJSONHeaders(referer, sentinel, so string) map[string]string {
	headers := map[string]string{
		"accept":         "application/json",
		"content-type":   "application/json",
		"sec-fetch-site": "same-origin",
		"sec-fetch-mode": "cors",
		"sec-fetch-dest": "empty",
		"referer":        referer,
		"origin":         "https://auth.openai.com",
		"priority":       "u=1, i",
	}
	if sentinel != "" {
		headers["openai-sentinel-token"] = sentinel
	}
	if so != "" {
		headers["openai-sentinel-so-token"] = so
	}
	return headers
}

func decodeMap(raw []byte) map[string]any {
	var value map[string]any
	if json.Unmarshal(raw, &value) != nil {
		return map[string]any{}
	}
	return value
}

func flowPageType(value map[string]any) string {
	containers := []map[string]any{value}
	if nested, ok := value["data"].(map[string]any); ok {
		containers = append(containers, nested)
	}
	urls := make([]string, 0, 6)
	for _, container := range containers {
		if container == nil {
			continue
		}
		if page, ok := container["page"].(map[string]any); ok {
			if text, okType := page["type"].(string); okType {
				return normalizePageType(text)
			}
			if pagePayload, okPayload := page["payload"].(map[string]any); okPayload {
				if text, okURL := pagePayload["url"].(string); okURL {
					urls = append(urls, text)
				}
			}
		}
		if text, okType := container["page_type"].(string); okType {
			return normalizePageType(text)
		}
		for _, key := range []string{"continue_url", "redirect_url", "url", "next", "location"} {
			if text, okURL := container[key].(string); okURL {
				urls = append(urls, text)
			}
		}
	}
	target := stringsLower(strings.Join(urls, " "))
	if strings.Contains(target, "log-in/"+passwordFlowName) || strings.Contains(target, "login/"+passwordFlowName) {
		return "login_" + passwordFlowName
	}
	if strings.Contains(target, "email-verification") || strings.Contains(target, "email-otp") {
		return "email_otp_verification"
	}
	return ""
}

func normalizePageType(value string) string {
	value = stringsLower(trimSpace(value))
	value = strings.NewReplacer("-", "_", "/", "_", " ", "_").Replace(value)
	return value
}

func responseError(resp *httpResponse) (string, string) {
	payload := decodeMap(resp.Body)
	code := ""
	message := ""
	if errObj, ok := payload["error"].(map[string]any); ok {
		code, _ = errObj["code"].(string)
		message, _ = errObj["message"].(string)
	}
	if code == "" {
		code, _ = payload["error_code"].(string)
	}
	if message == "" {
		message, _ = payload["message"].(string)
	}
	if message == "" {
		message = truncate(string(resp.Body), 200)
	}
	return code, message
}

func classifyOAuthHTTP(stage, code, prefix string, status int) error {
	lowerCode := stringsLower(code)
	if strings.Contains(lowerCode, "account_deactivated") || strings.Contains(lowerCode, "account_deleted") || strings.Contains(lowerCode, "account_banned") {
		return fatalErr(stage, "account_unusable", "账号已停用或被删除")
	}
	if status == 401 || status == 403 {
		return fatalErr(stage, "auth_rejected", fmt.Sprintf("%s：HTTP %d %s", prefix, status, code))
	}
	if status == 429 || status >= 500 {
		return stageErr(stage, "transient_http", fmt.Sprintf("%s：HTTP %d", prefix, status), true)
	}
	return fatalErr(stage, "rejected", fmt.Sprintf("%s：HTTP %d %s", prefix, status, code))
}

func decodeAuthSession(raw string) map[string]any {
	raw = trimSpace(raw)
	if raw == "" {
		return map[string]any{}
	}
	if unescaped, errUnescape := url.QueryUnescape(raw); errUnescape == nil && unescaped != "" {
		raw = unescaped
	}
	var fallback map[string]any
	for _, segment := range strings.Split(raw, ".") {
		payload := decodeJSONSegment(segment)
		if len(payload) == 0 {
			continue
		}
		if _, ok := payload["workspaces"]; ok {
			return payload
		}
		if _, ok := payload["workspace_id"]; ok {
			return payload
		}
		if fallback == nil {
			fallback = payload
		}
	}
	if fallback == nil {
		return map[string]any{}
	}
	return fallback
}

func decodeJSONSegment(segment string) map[string]any {
	segment = trimSpace(segment)
	if segment == "" {
		return map[string]any{}
	}
	encodings := []*base64.Encoding{
		base64.RawURLEncoding,
		base64.URLEncoding,
		base64.RawStdEncoding,
		base64.StdEncoding,
	}
	for _, encoding := range encodings {
		decoded, errDecode := encoding.DecodeString(segment)
		if errDecode != nil {
			continue
		}
		payload := decodeMap(decoded)
		if len(payload) > 0 {
			return payload
		}
	}
	return map[string]any{}
}

func extractTOTPFactorID(values ...map[string]any) string {
	stack := make([]any, 0, len(values))
	for _, value := range values {
		stack = append(stack, value)
	}
	for len(stack) > 0 {
		value := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		switch typed := value.(type) {
		case map[string]any:
			factorType, _ := typed["factor_type"].(string)
			if factorType == "" {
				factorType, _ = typed["type"].(string)
			}
			if stringsLower(factorType) == "totp" {
				id, _ := typed["factor_id"].(string)
				if id == "" {
					id, _ = typed["id"].(string)
				}
				if trimSpace(id) != "" {
					return trimSpace(id)
				}
			}
			for _, child := range typed {
				switch child.(type) {
				case map[string]any, []any:
					stack = append(stack, child)
				}
			}
		case []any:
			for _, child := range typed {
				switch child.(type) {
				case map[string]any, []any:
					stack = append(stack, child)
				}
			}
		}
	}
	return ""
}

func firstWorkspaceID(payload map[string]any) string {
	if id := workspaceIDFromValue(payload, 0); id != "" {
		return id
	}
	return ""
}

func workspaceIDFromValue(value any, depth int) string {
	if depth > 6 {
		return ""
	}
	switch typed := value.(type) {
	case map[string]any:
		if id, ok := typed["workspace_id"].(string); ok && trimSpace(id) != "" {
			return trimSpace(id)
		}
		if workspaces, ok := typed["workspaces"]; ok {
			if id := workspaceIDFromList(workspaces); id != "" {
				return id
			}
		}
		for _, key := range []string{"data", "session", "payload", "auth_session"} {
			if nested, ok := typed[key]; ok {
				if id := workspaceIDFromValue(nested, depth+1); id != "" {
					return id
				}
			}
		}
	case []any:
		for _, item := range typed {
			if id := workspaceIDFromValue(item, depth+1); id != "" {
				return id
			}
		}
	case string:
		if isWorkspaceUUID(typed) {
			return trimSpace(typed)
		}
	}
	return ""
}

func workspaceIDFromList(value any) string {
	switch typed := value.(type) {
	case []any:
		for _, item := range typed {
			switch entry := item.(type) {
			case map[string]any:
				if id, ok := entry["id"].(string); ok && trimSpace(id) != "" {
					return trimSpace(id)
				}
				if id, ok := entry["workspace_id"].(string); ok && trimSpace(id) != "" {
					return trimSpace(id)
				}
			case string:
				if isWorkspaceUUID(entry) {
					return trimSpace(entry)
				}
			}
		}
	case map[string]any:
		for key, item := range typed {
			if isWorkspaceUUID(key) {
				return key
			}
			if id, ok := item.(string); ok && isWorkspaceUUID(id) {
				return strings.TrimSpace(id)
			}
		}
	}
	return ""
}

func isWorkspaceUUID(value string) bool {
	value = trimSpace(value)
	return len(value) == 36 && strings.Count(value, "-") == 4
}

func sortedMapKeys(value map[string]any) []string {
	keys := make([]string, 0, len(value))
	for key := range value {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func redirectOrJSONURL(resp *httpResponse) string {
	if location := trimSpace(resp.Header.Get("Location")); location != "" {
		return resolveURL(resp.URL, location)
	}
	payload := decodeMap(resp.Body)
	for _, key := range []string{"redirect_url", "continue_url", "url", "next", "location"} {
		if value, ok := payload[key].(string); ok && trimSpace(value) != "" {
			return resolveURL(resp.URL, value)
		}
	}
	return ""
}

func followUntilCallback(ctx context.Context, sess *oauthSession, start string) (string, error) {
	current := start
	for hop := 0; hop < 15; hop++ {
		parsed, errParse := url.Parse(current)
		if errParse == nil && isCodexCallback(parsed) {
			return current, nil
		}
		resp, errDo := sess.do(ctx, http.MethodGet, current, navigationHeadersFor("https://auth.openai.com/", "https://auth.openai.com"), nil, false)
		if errDo != nil {
			return "", stageErr("oauth", "callback_network", "跟随后续跳转失败："+errDo.Error(), true)
		}
		location := trimSpace(resp.Header.Get("Location"))
		if location == "" {
			return "", stageErr("oauth", "callback_interrupted", fmt.Sprintf("未命中 callback：HTTP %d", resp.StatusCode), true)
		}
		current = resolveURL(resp.URL, location)
	}
	return "", stageErr("oauth", "callback_loop", "callback 跳转超过 15 跳", true)
}

func resolveURL(base, value string) string {
	value = trimSpace(value)
	if strings.HasPrefix(value, "http://") || strings.HasPrefix(value, "https://") {
		return value
	}
	baseURL, errParse := url.Parse(base)
	if errParse != nil {
		return "https://auth.openai.com" + value
	}
	ref, errRef := url.Parse(value)
	if errRef != nil {
		return value
	}
	return baseURL.ResolveReference(ref).String()
}

func extractCallbackCode(callbackURL, expectedState string) (string, error) {
	parsed, errParse := url.Parse(callbackURL)
	if errParse != nil {
		return "", fatalErr("oauth", "callback_invalid", "callback URL 无效")
	}
	values := parsed.Query()
	if errText := values.Get("error"); errText != "" {
		return "", fatalErr("oauth", "callback_error", firstNonEmpty(values.Get("error_description"), errText))
	}
	code := values.Get("code")
	if code == "" {
		return "", stageErr("oauth", "callback_missing_code", "callback 缺少 code", true)
	}
	if returned := values.Get("state"); returned != "" && returned != expectedState {
		return "", fatalErr("oauth", "state_mismatch", "callback state 不匹配")
	}
	return code, nil
}

type tokenResponse struct {
	IDToken      string `json:"id_token"`
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	ExpiresIn    int    `json:"expires_in"`
}

func exchangeCode(ctx context.Context, sess *oauthSession, code, verifier string) (tokenResponse, error) {
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("client_id", codexClientID)
	form.Set("code", code)
	form.Set("redirect_uri", codexRedirectURI)
	form.Set("code_verifier", verifier)
	headers := map[string]string{
		"accept":         "application/json",
		"content-type":   "application/x-www-form-urlencoded",
		"referer":        "https://auth.openai.com/",
		"origin":         "https://auth.openai.com",
		"sec-fetch-site": "same-origin",
		"sec-fetch-mode": "cors",
		"sec-fetch-dest": "empty",
	}
	resp, errDo := sess.do(ctx, http.MethodPost, codexTokenURL, headers, []byte(form.Encode()), false)
	if errDo != nil {
		return tokenResponse{}, stageErr("token", "token_network", "Token 交换请求失败："+errDo.Error(), true)
	}
	if resp.StatusCode != http.StatusOK {
		code, message := responseError(resp)
		return tokenResponse{}, classifyOAuthHTTP("token", code, "Token 交换失败："+message, resp.StatusCode)
	}
	var token tokenResponse
	if errUnmarshal := json.Unmarshal(resp.Body, &token); errUnmarshal != nil {
		return tokenResponse{}, stageErr("token", "token_decode", "Token 响应不是 JSON", true)
	}
	if token.AccessToken == "" || token.RefreshToken == "" {
		return tokenResponse{}, stageErr("token", "token_missing", "Token 响应缺少必要字段", true)
	}
	return token, nil
}

type idClaims struct {
	Email     string
	AccountID string
	PlanType  string
}

func parseIDTokenClaims(idToken string) idClaims {
	parts := strings.Split(idToken, ".")
	if len(parts) < 2 {
		return idClaims{}
	}
	decoded, errDecode := base64.RawURLEncoding.DecodeString(parts[1])
	if errDecode != nil {
		return idClaims{}
	}
	payload := decodeMap(decoded)
	claims := idClaims{}
	claims.Email, _ = payload["email"].(string)
	if claims.Email == "" {
		if profile, ok := payload["https://api.openai.com/profile"].(map[string]any); ok {
			claims.Email, _ = profile["email"].(string)
		}
	}
	if auth, ok := payload["https://api.openai.com/auth"].(map[string]any); ok {
		claims.AccountID, _ = auth["chatgpt_account_id"].(string)
		claims.PlanType, _ = auth["chatgpt_plan_type"].(string)
	}
	return claims
}

func buildCredential(token tokenResponse, claims idClaims, email string) map[string]any {
	now := time.Now().UTC()
	expires := now.Add(time.Duration(token.ExpiresIn) * time.Second)
	if token.ExpiresIn <= 0 {
		expires = now.Add(time.Hour)
	}
	return map[string]any{
		"id_token":      token.IDToken,
		"access_token":  token.AccessToken,
		"refresh_token": token.RefreshToken,
		"account_id":    claims.AccountID,
		"last_refresh":  now.Format(time.RFC3339),
		"email":         email,
		"type":          "codex",
		"expired":       expires.Format(time.RFC3339),
		"plan_type":     firstNonEmpty(claims.PlanType, "free"),
	}
}

func credentialFileName(email, plan string) string {
	safeEmail := strings.NewReplacer("/", "_", "\\", "_").Replace(trimSpace(email))
	if safeEmail == "" {
		safeEmail = "unknown"
	}
	plan = stringsLower(strings.NewReplacer("/", "_", "\\", "_", " ", "_").Replace(trimSpace(plan)))
	if plan == "" {
		return "codex-" + safeEmail + ".json"
	}
	return "codex-" + safeEmail + "-" + plan + ".json"
}

func waitForTOTPWindow(ctx context.Context) {
	remaining := 30 - time.Now().Unix()%30
	if remaining < 4 {
		sleepContext(ctx, time.Duration(remaining+1)*time.Second)
	}
}

func fillRandom(dst []byte) error {
	_, errRead := rand.Read(dst)
	return errRead
}

func parseExpiresIn(value any) int {
	switch typed := value.(type) {
	case float64:
		return int(typed)
	case int:
		return typed
	case string:
		parsed, _ := strconv.Atoi(typed)
		return parsed
	default:
		return 0
	}
}
