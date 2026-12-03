package autosms

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

func TestSentinelRequirementsTokenShape(t *testing.T) {
	config := defaultConfig()
	token, err := sentinelRequirementsToken("sid-123", config)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(token, "gAAAAAC") || !strings.HasSuffix(token, "~S") {
		t.Fatalf("unexpected token prefix/suffix: %q", token[:16])
	}
	encoded := strings.TrimSuffix(strings.TrimPrefix(token, "gAAAAAC"), "~S")
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		t.Fatal(err)
	}
	var values []any
	if err := json.Unmarshal(raw, &values); err != nil {
		t.Fatal(err)
	}
	if len(values) != 25 {
		t.Fatalf("fingerprint length = %d, want 25", len(values))
	}
	if values[14] != "sid-123" {
		t.Fatalf("sid = %v, want sid-123", values[14])
	}
	for _, index := range []int{18, 19, 20, 21, 22, 23, 24} {
		if number, ok := values[index].(float64); !ok || number != 0 {
			t.Fatalf("flag[%d] = %v, want 0", index, values[index])
		}
	}
}
