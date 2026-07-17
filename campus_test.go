package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseAccountPool(t *testing.T) {
	raw := `[{"username":"account1","password":"p,:1"},{"username":" account2 ","password":"p'2"}]`
	accounts, err := parseAccountPool(raw)
	if err != nil {
		t.Fatalf("parseAccountPool() error = %v", err)
	}
	if len(accounts) != 2 {
		t.Fatalf("len(accounts) = %d, want 2", len(accounts))
	}
	if accounts[1].Username != "account2" || accounts[1].Password != "p'2" {
		t.Fatalf("second account = %#v", accounts[1])
	}
}

func TestParseAccountPoolReportsExample(t *testing.T) {
	for _, raw := range []string{
		`[{"username":"account1","password":"password1"}`,
		`[{"username":"","password":"password1"}]`,
		`[{"username":"account1","password":""}]`,
		`null`,
	} {
		_, err := parseAccountPool(raw)
		if err == nil {
			t.Fatalf("parseAccountPool(%q) succeeded, want error", raw)
		}
		if !strings.Contains(err.Error(), accountPoolConfigExample) {
			t.Fatalf("error %q does not include config example", err)
		}
	}
}

func TestSaveAndLoadAccountPool(t *testing.T) {
	dir := t.TempDir()
	confFile := filepath.Join(dir, "campus.conf")
	app := &App{
		confFile: confFile,
		cfg:      defaultConfig(dir),
	}
	app.cfg.Accounts = []CampusAccount{
		{Username: "account1", Password: "comma,:password"},
		{Username: "account2", Password: "quote'and\nnewline"},
	}
	if err := app.activateAccount(0); err != nil {
		t.Fatal(err)
	}
	if err := app.SaveConfig(); err != nil {
		t.Fatalf("SaveConfig() error = %v", err)
	}

	content, err := os.ReadFile(confFile)
	if err != nil {
		t.Fatal(err)
	}
	text := string(content)
	if strings.Contains(text, "CAMPUS_USERNAME=") || strings.Contains(text, "CAMPUS_PASSWORD=") {
		t.Fatalf("saved config contains legacy credentials:\n%s", text)
	}
	if strings.Count(text, "CAMPUS_ACCOUNT_POOL=") != 1 {
		t.Fatalf("saved config does not contain one account-pool line:\n%s", text)
	}

	loaded := &App{confFile: confFile, cfg: defaultConfig(dir)}
	if err := loaded.LoadConfig(); err != nil {
		t.Fatalf("LoadConfig() error = %v", err)
	}
	if len(loaded.cfg.Accounts) != 2 {
		t.Fatalf("loaded account count = %d, want 2", len(loaded.cfg.Accounts))
	}
	if got := loaded.cfg.Accounts[1].Password; got != "quote'and\nnewline" {
		t.Fatalf("loaded password = %q", got)
	}
	if loaded.currentAccountIndex != 0 || loaded.cfg.Username != "account1" {
		t.Fatalf("loaded active account index=%d username=%q", loaded.currentAccountIndex, loaded.cfg.Username)
	}
}

func TestHeartbeatStartAccountIndex(t *testing.T) {
	t.Setenv(heartbeatAccountIndexEnv, "1")
	if got := heartbeatStartAccountIndex(3); got != 1 {
		t.Fatalf("heartbeatStartAccountIndex(3) = %d, want 1", got)
	}

	t.Setenv(heartbeatAccountIndexEnv, "9")
	if got := heartbeatStartAccountIndex(3); got != 0 {
		t.Fatalf("out-of-range index = %d, want 0", got)
	}
}

func TestEnvironmentWithValueReplacesExistingEntry(t *testing.T) {
	environment := []string{"PATH=/bin", heartbeatAccountIndexEnv + "=0"}
	got := environmentWithValue(environment, heartbeatAccountIndexEnv, "2")
	joined := strings.Join(got, "\n")
	if strings.Count(joined, heartbeatAccountIndexEnv+"=") != 1 {
		t.Fatalf("environment contains duplicate account index: %v", got)
	}
	if !strings.Contains(joined, heartbeatAccountIndexEnv+"=2") {
		t.Fatalf("environment does not contain updated account index: %v", got)
	}
}
