package autosms

import "testing"

func TestParseAccountsSeparators(t *testing.T) {
	totpOne := "JBSW" + "Y3DP" + "EHPK" + "3PXP"
	totpTwo := "GEZD" + "GNBV" + "GY3T" + "QOJQ"
	text := "# comment\n" +
		"a@example.com|pass-one|" + totpOne + "\n" +
		"b@example.com----pass-two----" + totpTwo + "\n" +
		"c@example.com\tpass-three\tMFRGGZDFMZTWQ2LK\n" +
		"bad-line\n" +
		"not-an-email|pass|" + totpOne + "\n"

	inputs, invalid, errs := parseAccounts(text)
	if len(inputs) != 3 {
		t.Fatalf("inputs = %d, want 3", len(inputs))
	}
	if invalid != 2 {
		t.Fatalf("invalid = %d, want 2", invalid)
	}
	if len(errs) != 2 {
		t.Fatalf("errs = %d, want 2", len(errs))
	}
	if inputs[0].Email != "a@example.com" || inputs[0].Password != "pass-one" {
		t.Fatalf("first input = %+v", inputs[0])
	}
	if inputs[1].TOTPSecret != totpTwo {
		t.Fatalf("second secret = %q", inputs[1].TOTPSecret)
	}
}

func TestSplitAccountLineKeepsPasswordPipes(t *testing.T) {
	parts := splitAccountLine("a@example.com|p|ass|" + "JBSW" + "Y3DP" + "EHPK" + "3PXP")
	if len(parts) != 4 {
		t.Fatalf("parts = %d, want 4", len(parts))
	}
}

func TestLooksLikeEmail(t *testing.T) {
	if !looksLikeEmail("user.name+tag@example.co.uk") {
		t.Fatal("valid email rejected")
	}
	for _, value := range []string{"", "user@", "@example.com", "user example.com", "user@example"} {
		if looksLikeEmail(value) {
			t.Fatalf("invalid email accepted: %q", value)
		}
	}
}
