package autosms

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestStoreEncryptsAndRoundTrips(t *testing.T) {
	home := t.TempDir()
	st, err := newStore(home)
	if err != nil {
		t.Fatal(err)
	}
	secret := "secret-key-value"
	password := "private-pw"
	totp := "JBSW" + "Y3DP" + "EHPK" + "3PXP"
	config := defaultConfig()
	config.HeroAPIKey = secret
	state := persistedState{
		Version: stateVersion,
		Config:  config,
		Accounts: []*Account{{
			ID:         "id-1",
			Email:      "private@example.com",
			Password:   password,
			TOTPSecret: totp,
			Status:     StatusWaiting,
		}},
	}
	if err := st.save(state); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(home, stateFileName))
	if err != nil {
		t.Fatal(err)
	}
	for _, plain := range []string{"private@example.com", password, secret, totp} {
		if strings.Contains(string(raw), plain) {
			t.Fatalf("state file contains plaintext %q", plain)
		}
	}
	info, err := os.Stat(filepath.Join(home, stateFileName))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("state permission = %o", info.Mode().Perm())
	}
	keyInfo, err := os.Stat(filepath.Join(home, keyFileName))
	if err != nil {
		t.Fatal(err)
	}
	if keyInfo.Mode().Perm() != 0o600 {
		t.Fatalf("key permission = %o", keyInfo.Mode().Perm())
	}
	loaded, err := st.load()
	if err != nil {
		t.Fatal(err)
	}
	if len(loaded.Accounts) != 1 || loaded.Accounts[0].Email != "private@example.com" {
		t.Fatalf("loaded = %+v", loaded)
	}
	if loaded.Config.HeroAPIKey != secret {
		t.Fatal("config not restored")
	}
}

func TestAccountIDStable(t *testing.T) {
	if accountID("A@Example.com") != accountID("a@example.com") {
		t.Fatal("account id is case sensitive")
	}
	if len(accountID("a@example.com")) != 24 {
		t.Fatalf("account id length = %d", len(accountID("a@example.com")))
	}
}
