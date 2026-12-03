package autosms

import (
	"context"
	"encoding/base64"
	"testing"
	"time"
)

func TestCredentialFileName(t *testing.T) {
	if got := credentialFileName("User@Example.com", "Plus"); got != "codex-User@Example.com-plus.json" {
		t.Fatalf("credentialFileName = %q", got)
	}
	if got := credentialFileName("", ""); got != "codex-unknown.json" {
		t.Fatalf("credentialFileName empty = %q", got)
	}
}

func TestExtractCallbackCode(t *testing.T) {
	code, err := extractCallbackCode("http://localhost:1455/auth/callback?code=ac_123&state=abc", "abc")
	if err != nil || code != "ac_123" {
		t.Fatalf("code=%q err=%v", code, err)
	}
	if _, err := extractCallbackCode("http://localhost:1455/auth/callback?code=ac_123&state=wrong", "abc"); err == nil {
		t.Fatal("state mismatch accepted")
	}
	if _, err := extractCallbackCode("http://localhost:1455/auth/callback?error=denied", "abc"); err == nil {
		t.Fatal("callback error accepted")
	}
}

func TestAdvanceAfterAuthStopsAtCallback(t *testing.T) {
	resp := &httpResponse{
		URL:  "https://auth.openai.com/mfa",
		Body: []byte(`{"continue_url":"http://localhost:1455/auth/callback?code=ac_123&state=abc"}`),
	}
	callback, landing, err := advanceAfterAuth(context.Background(), &oauthSession{}, resp)
	if err != nil {
		t.Fatalf("advanceAfterAuth error = %v", err)
	}
	if landing != "" {
		t.Fatalf("landing = %q, want empty", landing)
	}
	if code, errCode := extractCallbackCode(callback, "abc"); errCode != nil || code != "ac_123" {
		t.Fatalf("callback=%q code=%q err=%v", callback, code, errCode)
	}
}

func TestBuildCredential(t *testing.T) {
	token := tokenResponse{
		IDToken:      "id",
		AccessToken:  "access",
		RefreshToken: "refresh",
		ExpiresIn:    3600,
	}
	claims := idClaims{Email: "a@example.com", AccountID: "acct", PlanType: "plus"}
	credential := buildCredential(token, claims, "a@example.com")
	if credential["type"] != "codex" {
		t.Fatalf("type = %v", credential["type"])
	}
	if credential["account_id"] != "acct" || credential["plan_type"] != "plus" {
		t.Fatalf("credential = %+v", credential)
	}
	if _, ok := credential["expired"]; !ok {
		t.Fatal("missing expired")
	}
}

func TestDecodeAuthSessionAndWorkspace(t *testing.T) {
	payload := `{"workspaces":[{"id":"ws-1"}],"factors":[{"factor_type":"totp","id":"factor-1"}]}`
	encoded := base64.RawURLEncoding.EncodeToString([]byte(payload)) + ".signature"
	decoded := decodeAuthSession(encoded)
	if got := firstWorkspaceID(decoded); got != "ws-1" {
		t.Fatalf("workspace = %q", got)
	}
	if got := extractTOTPFactorID(decoded); got != "factor-1" {
		t.Fatalf("factor = %q", got)
	}
}

func TestDecodeAuthSessionFallbacks(t *testing.T) {
	payload := `{"data":{"workspaces":[{"id":"6f1e2d3c-4b5a-4978-8a9b-0c1d2e3f4a5b"}]}}`
	encoded := base64.URLEncoding.EncodeToString([]byte(payload))
	decoded := decodeAuthSession(encoded)
	if got := firstWorkspaceID(decoded); got != "6f1e2d3c-4b5a-4978-8a9b-0c1d2e3f4a5b" {
		t.Fatalf("workspace = %q", got)
	}
	if got := firstWorkspaceID(map[string]any{
		"auth_session": map[string]any{
			"workspaces": []any{map[string]any{"id": "ws-nested"}},
		},
	}); got != "ws-nested" {
		t.Fatalf("nested workspace = %q", got)
	}
}

func TestFlowPageType(t *testing.T) {
	payload := map[string]any{
		"page": map[string]any{"type": "email-otp-verification"},
	}
	if got := flowPageType(payload); got != "email_otp_verification" {
		t.Fatalf("page type = %q", got)
	}
	if got := flowPageType(map[string]any{
		"continue_url": "https://auth.openai.com/log-in/" + passwordFlowName,
	}); got != "login_"+passwordFlowName {
		t.Fatalf("%s page type = %q", passwordFlowName, got)
	}
	if got := flowPageType(map[string]any{
		"data": map[string]any{"redirect_url": "https://auth.openai.com/email-verification"},
	}); got != "email_otp_verification" {
		t.Fatalf("email URL page type = %q", got)
	}
}

func TestWaitForTOTPWindow(t *testing.T) {
	start := time.Now()
	waitForTOTPWindow(context.Background())
	if elapsed := time.Since(start); elapsed > 35*time.Second {
		t.Fatalf("waitForTOTPWindow took %s", elapsed)
	}
}
