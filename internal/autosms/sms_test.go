package autosms

import "testing"

func TestParseHeroActivationText(t *testing.T) {
	activation, ok := parseHeroActivation("ACCESS_NUMBER:12345:447700900123")
	if !ok {
		t.Fatal("activation not parsed")
	}
	if activation.ID != "12345" || activation.Phone != "447700900123" {
		t.Fatalf("activation = %+v", activation)
	}
	if _, ok := parseHeroActivation("NO_NUMBERS"); ok {
		t.Fatal("error response parsed as activation")
	}
}

func TestParseHeroActivationJSON(t *testing.T) {
	activation, ok := parseHeroActivation(`{"activationId":"abc","phoneNumber":"+1 (555) 010-9999"}`)
	if !ok {
		t.Fatal("activation not parsed")
	}
	if activation.ID != "abc" || activation.Phone != "15550109999" {
		t.Fatalf("activation = %+v", activation)
	}
}

func TestHeroErrorClassification(t *testing.T) {
	cases := []struct {
		title string
		fatal bool
	}{
		{"BAD_KEY", true},
		{"NO_BALANCE", true},
		{"NO_NUMBERS", false},
		{"SERVICE_UNAVAILABLE_REGION", false},
	}
	for _, item := range cases {
		err := heroError(item.title)
		typed, ok := err.(*StageError)
		if !ok {
			t.Fatalf("%s produced %T", item.title, err)
		}
		if typed.Fatal != item.fatal {
			t.Fatalf("%s fatal = %v, want %v", item.title, typed.Fatal, item.fatal)
		}
	}
}

func TestJSONPathAndTemplate(t *testing.T) {
	payload := map[string]any{
		"data": map[string]any{"phone": "+15550109999", "id": float64(42)},
	}
	if got := jsonPath(payload, "data.phone"); got != "+15550109999" {
		t.Fatalf("phone path = %q", got)
	}
	if got := jsonPath(payload, "data.id"); got != "42" {
		t.Fatalf("id path = %q", got)
	}
	got := renderTemplate("https://api/{service}?key={api_key}&id={{activation_id}}", map[string]string{
		"service":       "dr",
		"api_key":       "k",
		"activation_id": "9",
	})
	if got != "https://api/dr?key=k&id=9" {
		t.Fatalf("rendered = %q", got)
	}
}

func TestPhoneFailureReason(t *testing.T) {
	cases := map[string]string{
		`{"error":"too many requests"}`:    "send_limited",
		`{"error":"invalid phone number"}`: "invalid_phone",
		`{"error":"whatsapp required"}`:    "whatsapp_channel",
		``:                                 "",
	}
	for text, want := range cases {
		if got := phoneFailureReason(text, 200); got != want {
			t.Fatalf("phoneFailureReason(%q) = %q, want %q", text, got, want)
		}
	}
	expired := `{"error":{"message":"Your sign-in session is no longer valid. Please start over to continue.","code":"invalid_state"}}`
	if got := phoneFailureReason(expired, 409); got != "session_expired" {
		t.Fatalf("invalid_state reason = %q, want session_expired", got)
	}
}

func TestMaskPhone(t *testing.T) {
	if got := maskPhone("15550109999"); got != "+1***9999" {
		t.Fatalf("maskPhone = %q", got)
	}
}
