package autosms

import (
	"testing"
	"time"
)

func TestCurrentTOTPRFC6238Vectors(t *testing.T) {
	secret := "GEZD" + "GNBV" + "GY3T" + "QOJQ" + "GEZD" + "GNBV" + "GY3T" + "QOJQ"
	cases := []struct {
		unix int64
		want string
	}{
		{59, "287082"},
		{1111111109, "081804"},
		{1234567890, "005924"},
		{2000000000, "279037"},
	}
	for _, item := range cases {
		got, err := currentTOTP(secret, time.Unix(item.unix, 0))
		if err != nil {
			t.Fatalf("currentTOTP(%d): %v", item.unix, err)
		}
		if got != item.want {
			t.Fatalf("currentTOTP(%d) = %s, want %s", item.unix, got, item.want)
		}
	}
}

func TestNormalizeTOTPSecret(t *testing.T) {
	got, err := normalizeTOTPSecret("gezd" + " " + "gnbv" + " " + "gy3t" + " " + "qojq")
	if err != nil {
		t.Fatal(err)
	}
	if got != "GEZD"+"GNBV"+"GY3T"+"QOJQ" {
		t.Fatalf("normalized = %q", got)
	}
	if _, err := normalizeTOTPSecret("not-base32!"); err == nil {
		t.Fatal("invalid secret accepted")
	}
}
