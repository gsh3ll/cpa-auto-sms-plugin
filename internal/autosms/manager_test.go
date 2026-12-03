package autosms

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"
)

type fakeHost struct {
	saved []string
	logs  []string
}

func (f *fakeHost) SaveAuth(name string, raw []byte) (string, error) {
	f.saved = append(f.saved, name)
	return "/tmp/" + name, nil
}

func (f *fakeHost) Log(level, message string) {
	f.logs = append(f.logs, level+" "+message)
}

func newTestManager(t *testing.T) (*Manager, *fakeHost) {
	t.Helper()
	home := t.TempDir()
	st, err := newStore(home)
	if err != nil {
		t.Fatal(err)
	}
	config := defaultConfig()
	config.AutoStart = false
	config.ContinueUntilOK = false
	config.HeroAPIKey = "secret-key-value"
	config.HeroCountries = "33"
	if err := st.save(persistedState{Version: stateVersion, Config: config}); err != nil {
		t.Fatal(err)
	}
	host := &fakeHost{}
	return NewManager(host, Options{Home: home}), host
}

func TestImportSnapshotRedactsCredentials(t *testing.T) {
	manager, _ := newTestManager(t)
	totp := "JBSW" + "Y3DP" + "EHPK" + "3PXP"
	if _, err := manager.ImportText("a@example.com|pass-one|" + totp); err != nil {
		t.Fatal(err)
	}
	view := manager.snapshot()
	if view.Counts.Total != 1 || view.Counts.Waiting != 1 {
		t.Fatalf("counts = %+v", view.Counts)
	}
	account := view.Accounts[0]
	if account.Password != "" || account.TOTPSecret != "" {
		t.Fatalf("snapshot leaked credentials: %+v", account)
	}
	if account.Email != "a@example.com" {
		t.Fatalf("email = %q", account.Email)
	}
	for _, key := range []string{"preflight", "login", "mfa", "phone", "oauth", "token", "credential"} {
		if account.Checks[key] == nil {
			t.Fatalf("missing check %q", key)
		}
	}
}

func TestManagementStatusAndConfig(t *testing.T) {
	manager, _ := newTestManager(t)
	totp := "JBSW" + "Y3DP" + "EHPK" + "3PXP"
	if _, err := manager.ImportText("a@example.com|pass-one|" + totp); err != nil {
		t.Fatal(err)
	}
	status, headers, body := manager.Handle(ManagementRequest{
		Method: http.MethodGet,
		Path:   "/v0/management/plugins/cpa-auto-sms/status",
	})
	if status != http.StatusOK {
		t.Fatalf("status = %d body=%s", status, body)
	}
	if headers.Get("Content-Type") == "" {
		t.Fatal("missing content type")
	}
	var view StatusView
	if err := json.Unmarshal(body, &view); err != nil {
		t.Fatal(err)
	}
	if view.PluginID != "cpa-auto-sms" || view.Counts.Total != 1 {
		t.Fatalf("view = %+v", view)
	}

	secret := "secret-key-value"
	config := defaultConfig()
	config.SMSProvider = "hero"
	config.HeroAPIKey = secret
	config.HeroCountries = "33"
	config.AutoStart = false
	if err := manager.SaveConfig(config); err != nil {
		t.Fatal(err)
	}
	hint := manager.snapshot().Config.HeroAPIKeyHint
	if hint == "" || strings.Contains(hint, secret) {
		t.Fatalf("hint leaked key: %q", hint)
	}
}

func TestStopMarksQueueStopped(t *testing.T) {
	manager, _ := newTestManager(t)
	totp := "JBSW" + "Y3DP" + "EHPK" + "3PXP"
	if _, err := manager.ImportText("a@example.com|pass-one|" + totp); err != nil {
		t.Fatal(err)
	}
	if err := manager.Action(ActionRequest{Action: "stop"}); err != nil {
		t.Fatal(err)
	}
	view := manager.snapshot()
	if view.Counts.Stopped != 1 {
		t.Fatalf("counts = %+v", view.Counts)
	}
	if view.Accounts[0].Status != StatusStopped {
		t.Fatalf("status = %q", view.Accounts[0].Status)
	}
	if err := manager.Action(ActionRequest{Action: "delete", IDs: []string{view.Accounts[0].ID}}); err != nil {
		t.Fatal(err)
	}
	if got := manager.snapshot().Counts.Total; got != 0 {
		t.Fatalf("total after delete = %d", got)
	}
}

func TestWorkerExitsWhenQueueEmpty(t *testing.T) {
	home := t.TempDir()
	manager := NewManager(&fakeHost{}, Options{Home: home})
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if !manager.snapshot().WorkerRunning {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("worker did not exit on empty queue")
}

func TestOptionsFromConfigYAML(t *testing.T) {
	options := OptionsFromConfigYAML([]byte("home: /tmp/cpa-auto-sms-test\nauto_start: false\n"))
	if options.Home != "/tmp/cpa-auto-sms-test" {
		t.Fatalf("home = %q", options.Home)
	}
	if options.AutoStart == nil || *options.AutoStart {
		t.Fatalf("auto_start = %v", options.AutoStart)
	}

	home := t.TempDir()
	manager := NewManager(&fakeHost{}, Options{Home: home, AutoStart: options.AutoStart})
	if manager.snapshot().Config.AutoStart {
		t.Fatal("auto_start=false was not applied before worker start")
	}
	if manager.snapshot().WorkerRunning {
		t.Fatal("worker started despite auto_start=false")
	}
}

func TestNormalizeConfigClamps(t *testing.T) {
	config := Config{
		SMSProvider:    "unknown",
		PollInterval:   0,
		CodeWait:       1,
		PhoneAttempts:  0,
		RequestTimeout: 1,
		RetryDelay:     1,
		MaxRetryDelay:  1,
		MaxAttempts:    -1,
	}
	normalizeConfig(&config)
	if config.SMSProvider != "hero" {
		t.Fatalf("provider = %q", config.SMSProvider)
	}
	if config.PollInterval != 1 || config.CodeWait != 15 || config.PhoneAttempts != 1 {
		t.Fatalf("clamped = %+v", config)
	}
	if config.MaxRetryDelay < config.RetryDelay {
		t.Fatalf("max retry delay < base: %+v", config)
	}
	if config.MaxAttempts != 0 {
		t.Fatalf("max attempts = %d", config.MaxAttempts)
	}
}

func TestNextBackoff(t *testing.T) {
	if got := nextBackoff(1, 60, 1800); got != 60*time.Second {
		t.Fatalf("attempt 1 = %s", got)
	}
	if got := nextBackoff(3, 60, 1800); got != 240*time.Second {
		t.Fatalf("attempt 3 = %s", got)
	}
	if got := nextBackoff(20, 60, 1800); got != 1800*time.Second {
		t.Fatalf("attempt 20 = %s", got)
	}
}

func TestRedactText(t *testing.T) {
	secret := "abcd1234secret"
	input := "api_key=" + secret + " user@example.com phone +15550109999 Bearer abcdefghijklmnopqrstuvwxyz"
	output := redactText(input)
	if strings.Contains(output, secret) || strings.Contains(output, "user@example.com") || strings.Contains(output, "+15550109999") {
		t.Fatalf("redaction failed: %q", output)
	}
	if !strings.Contains(output, "[redacted]") {
		t.Fatalf("missing redaction marker: %q", output)
	}
}

func TestConfigSnapshotRedactsAndRestoresGenericSecrets(t *testing.T) {
	manager, _ := newTestManager(t)
	manager.mu.Lock()
	previous := manager.state.Config
	manager.mu.Unlock()
	previous.SMSProvider = "hero"
	previous.ProxyURL = "http://proxy-user:proxy-dummy-pass@127.0.0.1:8080"
	previous.GenericAcquireURL = "https://sms.example.com/take?key=acquire-key-value"
	previous.GenericPollURL = "https://sms.example.com/code?token=poll-token-value&id={id}"
	previous.GenericCompleteURL = "https://sms.example.com/done?key=complete-key-value"
	previous.GenericCancelURL = "https://sms.example.com/cancel?key=cancel-key-value"
	previous.GenericHeaders = `{"Authorization":"Bearer header-secret-value","X-Client":"cpa"}`
	previous.GenericAcquireBody = `{"api_key":"body-secret-value","service":"{service}"}`
	previous.GenericPollBody = `{"token":"poll-body-secret","id":"{id}"}`
	if err := manager.SaveConfig(previous); err != nil {
		t.Fatal(err)
	}

	view := manager.snapshot().Config
	rawView := strings.Join([]string{
		view.ProxyURL, view.GenericAcquireURL, view.GenericPollURL,
		view.GenericCompleteURL, view.GenericCancelURL, view.GenericHeaders,
		view.GenericAcquireBody, view.GenericPollBody,
	}, " ")
	for _, secret := range []string{
		"proxy-pass-value", "acquire-key-value", "poll-token-value",
		"complete-key-value", "cancel-key-value", "header-secret-value",
		"body-secret-value", "poll-body-secret",
	} {
		if strings.Contains(rawView, secret) {
			t.Fatalf("snapshot leaked generic secret %q: %s", secret, rawView)
		}
	}

	incoming := previous
	incoming.ProxyURL = view.ProxyURL
	incoming.GenericAcquireURL = view.GenericAcquireURL + "&extra=1"
	incoming.GenericPollURL = view.GenericPollURL
	incoming.GenericCompleteURL = view.GenericCompleteURL
	incoming.GenericCancelURL = view.GenericCancelURL
	incoming.GenericHeaders = `{"Authorization":"***","X-Client":"cpa","X-Extra":"1"}`
	incoming.GenericAcquireBody = view.GenericAcquireBody
	incoming.GenericPollBody = view.GenericPollBody
	if err := manager.SaveConfig(incoming); err != nil {
		t.Fatal(err)
	}

	manager.mu.RLock()
	restored := manager.state.Config
	manager.mu.RUnlock()
	if restored.ProxyURL != previous.ProxyURL {
		t.Fatalf("proxy not restored: %q", restored.ProxyURL)
	}
	if !strings.Contains(restored.GenericAcquireURL, "key=acquire-key-value") ||
		!strings.Contains(restored.GenericAcquireURL, "extra=1") {
		t.Fatalf("acquire URL not merged: %q", restored.GenericAcquireURL)
	}
	if restored.GenericPollURL != previous.GenericPollURL {
		t.Fatalf("poll URL not restored: %q", restored.GenericPollURL)
	}
	if restored.GenericCompleteURL != previous.GenericCompleteURL ||
		restored.GenericCancelURL != previous.GenericCancelURL {
		t.Fatalf("complete/cancel not restored: %q %q", restored.GenericCompleteURL, restored.GenericCancelURL)
	}
	if restored.GenericHeaders != `{"Authorization":"Bearer header-secret-value","X-Client":"cpa","X-Extra":"1"}` {
		t.Fatalf("headers not merged: %q", restored.GenericHeaders)
	}
	if restored.GenericAcquireBody != previous.GenericAcquireBody ||
		restored.GenericPollBody != previous.GenericPollBody {
		t.Fatalf("bodies not restored: %q %q", restored.GenericAcquireBody, restored.GenericPollBody)
	}
}
