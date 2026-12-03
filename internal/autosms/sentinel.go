package autosms

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const sentinelSV = "20260219f9f6"

func (m *Manager) sentinelHeaders(ctx context.Context, sess *oauthSession, flow string) (string, string, error) {
	challenge, errChallenge := m.requestSentinelChallenge(ctx, sess, flow)
	if errChallenge != nil {
		return "", "", errChallenge
	}
	return m.runSentinelJS(ctx, sess, flow, challenge)
}

func (m *Manager) requestSentinelChallenge(ctx context.Context, sess *oauthSession, flow string) (map[string]any, error) {
	p, errP := sentinelRequirementsToken(sess.sentinelSID, sess.config)
	if errP != nil {
		return nil, errP
	}
	body, _ := json.Marshal(map[string]any{
		"p":    p,
		"id":   sess.deviceID,
		"flow": flow,
	})
	headers := map[string]string{
		"accept":         "*/*",
		"content-type":   "text/plain;charset=UTF-8",
		"origin":         "https://sentinel.openai.com",
		"referer":        "https://sentinel.openai.com/backend-api/sentinel/frame.html?sv=" + sentinelSV,
		"sec-fetch-site": "same-origin",
		"sec-fetch-mode": "cors",
		"sec-fetch-dest": "empty",
		"priority":       "u=1, i",
	}
	resp, errDo := sess.do(ctx, "POST", "https://sentinel.openai.com/backend-api/sentinel/req", headers, body, false)
	if errDo != nil {
		return nil, stageErr("login", "sentinel_network", "Sentinel 请求失败："+errDo.Error(), true)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, stageErr("login", "sentinel_http", fmt.Sprintf("Sentinel HTTP %d", resp.StatusCode), resp.StatusCode >= 500)
	}
	var challenge map[string]any
	if errUnmarshal := json.Unmarshal(resp.Body, &challenge); errUnmarshal != nil {
		return nil, stageErr("login", "sentinel_decode", "Sentinel 返回了非 JSON 响应", true)
	}
	return challenge, nil
}

func (m *Manager) runSentinelJS(ctx context.Context, sess *oauthSession, flow string, challenge map[string]any) (string, string, error) {
	if len(m.sentinel) == 0 {
		return "", "", fatalErr("login", "sentinel_asset_missing", "插件未内置 Sentinel SDK")
	}
	dir, errDir := m.store.writeSentinelAssets(m.sentinel)
	if errDir != nil {
		return "", "", fatalErr("login", "sentinel_asset_write", "写入 Sentinel 资源失败："+errDir.Error())
	}
	nodeExe, errNode := resolveNodeExecutable(sess.config.NodePath)
	if errNode != nil {
		return "", "", fatalErr("login", "node_missing", "未找到 Node.js；请安装 Node 或在插件配置中填写 node_path")
	}
	challengeFile := filepath.Join(dir, "challenge-"+randomHex(8)+".json")
	challengeRaw, _ := json.Marshal(challenge)
	if errWrite := os.WriteFile(challengeFile, challengeRaw, 0o600); errWrite != nil {
		return "", "", fatalErr("login", "sentinel_challenge_write", "写入 Sentinel challenge 失败")
	}
	defer os.Remove(challengeFile)

	pageURL := map[string]string{
		"authorize_continue": "https://auth.openai.com/email-verification",
		"password_verify":    "https://auth.openai.com/log-in/password",
		"mfa_verify":         "https://auth.openai.com/mfa",
	}[flow]
	if pageURL == "" {
		pageURL = "https://auth.openai.com/log-in"
	}
	secondsEast := int64(8 * 3600)
	if location, errLoad := time.LoadLocation(sess.config.Timezone); errLoad == nil {
		_, offset := time.Now().In(location).Zone()
		secondsEast = int64(offset)
	}
	args := []string{
		filepath.Join(dir, "sentinel-runner.js"),
		"--challenge-file", challengeFile,
		"--flow", flow,
		"--device-id", sess.deviceID,
		"--sentinel-sid", sess.sentinelSID,
		"--react-listening-key", sess.reactListeningKey,
		"--react-container-key", sess.reactContainerKey,
		"--react-resources-key", sess.reactResourcesKey,
		"--page-url", pageURL,
		"--user-agent", sess.config.UserAgent,
		"--browser-family", "chrome",
		"--navigator-platform", "MacIntel",
		"--navigator-vendor", "Google Inc.",
		"--user-agent-data-platform", "macOS",
		"--request-idle-callback", "0",
		"--sdk", filepath.Join(dir, "sdk.js"),
		"--script-src", "https://sentinel.openai.com/sentinel/" + sentinelSV + "/sdk.js",
		"--width", "1680",
		"--height", "1050",
		"--cores", "8",
		"--language", sess.config.Locale,
		"--languages", sess.config.Locale,
		"--time-zone", sess.config.Timezone,
		"--timezone-name", timezoneDisplayName(sess.config.Timezone),
		"--timezone-offset-minutes", strconv.FormatInt(secondsEast/60, 10),
		"--js-heap-size-limit", "4294705152",
		"--device-memory", "8",
		"--device-pixel-ratio", "2",
		"--chrome-major", "149",
		"--chrome-full-version", "149.0.0.0",
		"--sec-ch-ua", `"Google Chrome";v="149", "Chromium";v="149", "Not)A;Brand";v="24"`,
		"--sec-ch-ua-platform", `"macOS"`,
		"--sec-ch-ua-full-version-list", `"Google Chrome";v="149.0.0.0", "Chromium";v="149.0.0.0", "Not)A;Brand";v="24.0.0.0"`,
		"--sec-ch-ua-platform-version", `"15.7.0"`,
		"--sec-ch-ua-arch", `"arm"`,
		"--sec-ch-ua-bitness", `"64"`,
		"--sec-ch-ua-model", `""`,
		"--cookie", sess.cookieHeader(),
	}
	runCtx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	cmd := exec.CommandContext(runCtx, nodeExe, args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(),
		"SENTINEL_CONFIG=__none__",
		"TZ="+sess.config.Timezone,
	)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	errRun := cmd.Run()
	if runCtx.Err() == context.DeadlineExceeded {
		return "", "", stageErr("login", "sentinel_timeout", "Sentinel 生成超时", true)
	}
	if errRun != nil {
		detail := truncate(strings.TrimSpace(stderr.String()), 220)
		return "", "", stageErr("login", "sentinel_runner", "Sentinel 生成失败："+firstNonEmpty(detail, errRun.Error()), true)
	}
	tokenText := strings.TrimSpace(stdout.String())
	if tokenText == "" {
		return "", "", stageErr("login", "sentinel_empty", "Sentinel 输出为空", true)
	}
	var parsed map[string]any
	if errUnmarshal := json.Unmarshal([]byte(tokenText), &parsed); errUnmarshal != nil {
		return "", "", stageErr("login", "sentinel_bad_output", "Sentinel 输出不是合法 JSON", true)
	}
	for _, key := range []string{"p", "c", "id", "flow"} {
		if _, ok := parsed[key]; !ok {
			return "", "", stageErr("login", "sentinel_bad_output", "Sentinel 输出缺少 "+key, true)
		}
	}
	soHeader := ""
	if soValue, ok := parsed["so"]; ok && soValue != nil {
		soHeaderRaw, _ := json.Marshal(map[string]any{
			"so":   soValue,
			"c":    parsed["c"],
			"id":   sess.deviceID,
			"flow": flow,
		})
		soHeader = string(soHeaderRaw)
	}
	return tokenText, soHeader, nil
}

func resolveNodeExecutable(configured string) (string, error) {
	candidates := []string{
		trimSpace(configured),
		trimSpace(os.Getenv("CPA_SMS_NODE")),
		trimSpace(os.Getenv("NODE_EXECUTABLE")),
	}
	for _, candidate := range candidates {
		if candidate == "" {
			continue
		}
		if info, errStat := os.Stat(candidate); errStat == nil && !info.IsDir() {
			return candidate, nil
		}
		if path, errLook := exec.LookPath(candidate); errLook == nil {
			return path, nil
		}
	}
	for _, name := range []string{"node", "nodejs", "node.exe"} {
		if path, errLook := exec.LookPath(name); errLook == nil {
			return path, nil
		}
	}
	for _, candidate := range []string{
		"/opt/homebrew/bin/node",
		"/usr/local/bin/node",
		"/usr/bin/node",
		"/Applications/Codex.app/Contents/Resources/node",
	} {
		if info, errStat := os.Stat(candidate); errStat == nil && !info.IsDir() {
			return candidate, nil
		}
	}
	return "", fmt.Errorf("node executable not found")
}

func sentinelRequirementsToken(deviceID string, config Config) (string, error) {
	now := time.Now()
	location, errLocation := time.LoadLocation(config.Timezone)
	if errLocation != nil {
		location = time.UTC
	}
	local := now.In(location)
	_, offsetSeconds := local.Zone()
	sign := "+"
	if offsetSeconds < 0 {
		sign = "-"
		offsetSeconds = -offsetSeconds
	}
	gmt := fmt.Sprintf("GMT%s%02d%02d", sign, offsetSeconds/3600, (offsetSeconds%3600)/60)
	dateText := local.Format("Mon Jan 02 2006 15:04:05") + " " + gmt + " (" + timezoneDisplayName(config.Timezone) + ")"
	perfNow := randomFloat(1000, 8000)
	timeOrigin := float64(now.UnixMilli()) - perfNow
	scriptSrc := randomChoice([]string{
		"https://accounts.google.com/gsi/client",
		"https://chatgpt.com/cdn-cgi/challenge-platform/scripts/jsd/api.js?onload=jsdOnload",
		"https://sentinel.openai.com/sentinel/" + sentinelSV + "/sdk.js",
	})
	navigatorProp := randomChoice([]string{
		"getBattery",
		"getGamepads",
		"javaEnabled",
		"sendBeacon",
		"vibrate",
	})
	documentKey := randomChoice([]string{
		"currentScript", "scripts", "cookie", "URL", "documentURI", "referrer",
		"title", "characterSet", "compatMode", "contentType", "readyState",
		"visibilityState", "hidden", "hasFocus", "documentElement", "body",
	})
	windowKey := randomChoice([]string{
		"window", "self", "top", "parent", "frames", "navigator", "screen",
		"location", "localStorage", "sessionStorage", "history", "innerWidth",
		"innerHeight", "outerWidth", "outerHeight", "devicePixelRatio", "chrome",
		"performance", "crypto", "TextEncoder", "URL", "URLSearchParams",
	})
	configArray := []any{
		1680 + 1050,
		dateText,
		4294705152,
		1,
		config.UserAgent,
		scriptSrc,
		"",
		config.Locale,
		config.Locale,
		randomInt(1, 100),
		navigatorProp,
		documentKey,
		windowKey,
		perfNow,
		deviceID,
		"",
		8,
		timeOrigin,
		0,
		0,
		0,
		0,
		0,
		0,
		0,
	}
	raw, errMarshal := json.Marshal(configArray)
	if errMarshal != nil {
		return "", errMarshal
	}
	return "gAAAAAC" + base64.StdEncoding.EncodeToString(raw) + "~S", nil
}

func timezoneDisplayName(zone string) string {
	switch zone {
	case "Asia/Singapore":
		return "Singapore Standard Time"
	case "Asia/Shanghai":
		return "China Standard Time"
	case "Asia/Tokyo":
		return "Japan Standard Time"
	case "America/Los_Angeles":
		return "Pacific Daylight Time"
	case "Europe/London":
		return "British Summer Time"
	case "Europe/Berlin":
		return "Central European Summer Time"
	default:
		return zone
	}
}

func randomInt(minimum, maximum int) int {
	if maximum <= minimum {
		return minimum
	}
	n, err := rand.Int(rand.Reader, big.NewInt(int64(maximum-minimum+1)))
	if err != nil {
		return minimum
	}
	return minimum + int(n.Int64())
}

func randomFloat(minimum, maximum float64) float64 {
	n, err := rand.Int(rand.Reader, big.NewInt(1_000_000))
	if err != nil {
		return minimum
	}
	return minimum + (maximum-minimum)*float64(n.Int64())/1_000_000
}

func randomChoice(values []string) string {
	if len(values) == 0 {
		return ""
	}
	return values[randomInt(0, len(values)-1)]
}
