package appcfg

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"claude-tunnel/internal/rules"
)

const testProxyURL = "http://127.0.0.1:17890"

func TestLoadSaveMask(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, AppsFileName)

	// Missing file -> AppDefault.
	mask, err := LoadMask(path)
	if err != nil {
		t.Fatalf("LoadMask missing: %v", err)
	}
	if mask != rules.AppDefault {
		t.Fatalf("LoadMask missing = %d, want %d", mask, rules.AppDefault)
	}

	// Save custom mask and verify explicit booleans and permissions.
	want := rules.AppChrome | rules.AppComet | rules.AppBrowserClaw | rules.AppBrowserOS | rules.AppBrowserOSNeo | rules.AppFirefox | rules.AppClaude | rules.AppCodex
	if err := SaveMask(path, want|0x8000); err != nil {
		t.Fatalf("SaveMask: %v", err)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %v, want 0600", fi.Mode().Perm())
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"chrome", "comet", "browserclaw", "browseros", "browseros_neo", "firefox", "antigravity", "orca", "claude", "codex", "chatgpt", "gemini"} {
		v, ok := obj[key]
		if !ok {
			t.Fatalf("apps.json missing key %q: %s", key, raw)
		}
		if _, isBool := v.(bool); !isBool {
			t.Fatalf("apps.json[%q] not bool: %T", key, v)
		}
	}
	if obj["orca"] != false {
		t.Fatalf("apps.json[orca] = %v, want false when AppOrca unset", obj["orca"])
	}

	got, err := LoadMask(path)
	if err != nil {
		t.Fatalf("LoadMask saved: %v", err)
	}
	if got != want {
		t.Fatalf("LoadMask saved = %d, want %d", got, want)
	}

	// Round-trip of all 12 bits.
	if err := SaveMask(path, rules.AppAll); err != nil {
		t.Fatalf("SaveMask AppAll: %v", err)
	}
	if gotAll, err := LoadMask(path); err != nil || gotAll != rules.AppAll {
		t.Fatalf("LoadMask AppAll = %d, %v; want %d", gotAll, err, rules.AppAll)
	}

	// Legacy JSON without "orca" defaults Orca ON (AppOrca) and keeps 5 new browsers OFF.
	legacy := `{"chrome":true,"antigravity":false,"claude":true,"codex":true,"chatgpt":false,"gemini":true}`
	if err := os.WriteFile(path, []byte(legacy), 0o600); err != nil {
		t.Fatal(err)
	}
	wantLegacy := rules.AppChrome | rules.AppOrca | rules.AppClaude | rules.AppCodex | rules.AppGemini
	if gotLegacy, err := LoadMask(path); err != nil || gotLegacy != wantLegacy {
		t.Fatalf("LoadMask legacy = %d, %v; want %d", gotLegacy, err, wantLegacy)
	}

	// Invalid JSON returns error.
	if err := os.WriteFile(path, []byte(`null`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadMask(path); err == nil {
		t.Fatal("LoadMask accepted null")
	}
	if err := os.WriteFile(path, []byte(`{bad`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadMask(path); err == nil {
		t.Fatal("LoadMask accepted invalid JSON")
	}
}

func TestDomainAppMask(t *testing.T) {
	cases := []struct {
		host string
		want uint32
	}{
		{"claude.ai", rules.AppClaude},
		{"API.Anthropic.com.", rules.AppClaude},
		{"claude.com", rules.AppClaude},
		{"orca.dev", rules.AppOrca},
		{"connector.orca.dev", rules.AppOrca},
		{"onorca.dev", rules.AppOrca},
		{"login.onorca.dev.", rules.AppOrca},
		{"notorca.dev", 0},
		{"antigravity.google", rules.AppAntigravity},
		{"antigravity.google.com", rules.AppAntigravity},
		{"sub.antigravity.google.", rules.AppAntigravity},
		{"daily-cloudcode-pa.googleapis.com", rules.AppAntigravity},
		{"daily-cloudcode-pa.sandbox.googleapis.com", rules.AppAntigravity},
		{"cloudcode-pa.googleapis.com", rules.AppAntigravity},
		{"aicode.googleapis.com", rules.AppAntigravity},
		{"businessaicode.googleapis.com", rules.AppAntigravity},
		{"autopush-aicode.sandbox.googleapis.com", rules.AppAntigravity},
		{"aiplatform.googleapis.com", rules.AppAntigravity},
		{"sub.aiplatform.googleapis.com", rules.AppAntigravity},
		{"codex-cloud-backend.chatgpt.com", rules.AppCodex | rules.AppChatGPT},
		{"codex-portals.api.openai.com.", rules.AppCodex | rules.AppChatGPT},
		{"chatgpt.com", rules.AppChatGPT},
		{"api.openai.com", rules.AppChatGPT},
		{"cdn.oaistatic.com", rules.AppChatGPT},
		{"files.oaiusercontent.com", rules.AppChatGPT},
		{"gemini.google.com", rules.AppGemini},
		{"aistudio.google.com", rules.AppGemini},
		{"makersuite.google.com", rules.AppGemini},
		{"generativelanguage.googleapis.com", rules.AppGemini},
		{"alkalimakersuite-pa.clients6.google.com", rules.AppGemini},
		{"bard.google.com", rules.AppGemini},
		{"GEMINI.GOOGLE.COM.", rules.AppGemini},
		// Non-matches
		{"", 0},
		{".", 0},
		{"claude.ai..", 0},
		{"notclaude.ai", 0},
		{"myopenai.com", 0},
		{"google.com", 0},
		{"googleapis.com", 0},
		{"example.com", 0},
	}
	for _, tc := range cases {
		if got := DomainAppMask(tc.host); got != tc.want {
			t.Errorf("DomainAppMask(%q) = %d, want %d", tc.host, got, tc.want)
		}
	}
}

func TestApplyRestoreCodex_MissingParentDir(t *testing.T) {
	dir := t.TempDir()
	codexDir := filepath.Join(dir, "home", ".codex")
	cfgPath := filepath.Join(codexDir, "config.toml")
	backup := filepath.Join(dir, "backup")

	if err := ApplyCodex(cfgPath, backup); err != nil {
		t.Fatalf("ApplyCodex missing parent: %v", err)
	}
	if _, err := os.Stat(codexDir); !os.IsNotExist(err) {
		t.Fatal(".codex directory was created when missing")
	}
	if _, err := os.Stat(backup); !os.IsNotExist(err) {
		t.Fatal("backup directory was created when .codex missing")
	}
}

func TestApplyRestoreCodex_CreatesAndRemovesMissingFile(t *testing.T) {
	dir := t.TempDir()
	codexDir := filepath.Join(dir, "home", ".codex")
	if err := os.MkdirAll(codexDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(codexDir, "config.toml")
	backup := filepath.Join(dir, "backup")

	if err := ApplyCodex(cfgPath, backup); err != nil {
		t.Fatalf("ApplyCodex: %v", err)
	}
	got, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	want := "[features]\nrespect_system_proxy = true\n"
	if string(got) != want {
		t.Fatalf("created config.toml:\n%q\nwant:\n%q", got, want)
	}
	if _, err := os.Stat(filepath.Join(backup, CodexOrigName)); !os.IsNotExist(err) {
		t.Fatal(".orig created for newly-created config.toml")
	}

	// Idempotent second ApplyCodex.
	if err := ApplyCodex(cfgPath, backup); err != nil {
		t.Fatalf("second ApplyCodex: %v", err)
	}

	if err := RestoreCodex(cfgPath, backup); err != nil {
		t.Fatalf("RestoreCodex: %v", err)
	}
	if _, err := os.Stat(cfgPath); !os.IsNotExist(err) {
		t.Fatalf("config.toml still exists after RestoreCodex")
	}
	if _, err := os.Stat(filepath.Join(backup, CodexRecordName)); !os.IsNotExist(err) {
		t.Fatalf("codex record still exists after RestoreCodex")
	}
}

func TestApplyRestoreCodex_AppendsSectionAndPreservesComplexTables(t *testing.T) {
	const orig = `model = "gpt-5"
# a comment with [brackets]

[plugins."github@openai-curated"]
enabled = true

[[projects]]
path = "/tmp/demo"
`
	dir := t.TempDir()
	codexDir := filepath.Join(dir, ".codex")
	if err := os.MkdirAll(codexDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(codexDir, "config.toml")
	if err := os.WriteFile(cfgPath, []byte(orig), 0o640); err != nil {
		t.Fatal(err)
	}
	backup := filepath.Join(dir, "backup")

	if err := ApplyCodex(cfgPath, backup); err != nil {
		t.Fatalf("ApplyCodex: %v", err)
	}
	got, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	want := orig + "\n[features]\nrespect_system_proxy = true\n"
	if string(got) != want {
		t.Fatalf("ApplyCodex result:\n%s\nwant:\n%s", got, want)
	}
	fi, _ := os.Stat(cfgPath)
	if fi.Mode().Perm() != 0o640 {
		t.Fatalf("mode = %v, want 0640", fi.Mode().Perm())
	}
	origBak, err := os.ReadFile(filepath.Join(backup, CodexOrigName))
	if err != nil || string(origBak) != orig {
		t.Fatalf(".orig mismatch: %v\n%s", err, origBak)
	}

	// Idempotent check (modtime untouched).
	fi1, _ := os.Stat(cfgPath)
	time.Sleep(20 * time.Millisecond)
	if err := ApplyCodex(cfgPath, backup); err != nil {
		t.Fatal(err)
	}
	fi2, _ := os.Stat(cfgPath)
	if !fi1.ModTime().Equal(fi2.ModTime()) {
		t.Fatal("second ApplyCodex rewrote config.toml")
	}

	if err := RestoreCodex(cfgPath, backup); err != nil {
		t.Fatalf("RestoreCodex: %v", err)
	}
	restored, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(restored) != orig {
		t.Fatalf("restored:\n%q\nwant:\n%q", restored, orig)
	}
}

func TestApplyRestoreCodex_ExistingFeaturesBeforeComplexTable(t *testing.T) {
	const orig = `[features]
shell_tool = true

[plugins."github@openai-curated"]
enabled = true
respect_system_proxy = false
`
	dir := t.TempDir()
	codexDir := filepath.Join(dir, ".codex")
	if err := os.MkdirAll(codexDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(codexDir, "config.toml")
	if err := os.WriteFile(cfgPath, []byte(orig), 0o600); err != nil {
		t.Fatal(err)
	}
	backup := filepath.Join(dir, "backup")

	if err := ApplyCodex(cfgPath, backup); err != nil {
		t.Fatalf("ApplyCodex: %v", err)
	}
	got, _ := os.ReadFile(cfgPath)
	want := `[features]
shell_tool = true
respect_system_proxy = true

[plugins."github@openai-curated"]
enabled = true
respect_system_proxy = false
`
	if string(got) != want {
		t.Fatalf("ApplyCodex inserted wrongly:\n%s\nwant:\n%s", got, want)
	}

	if err := RestoreCodex(cfgPath, backup); err != nil {
		t.Fatalf("RestoreCodex: %v", err)
	}
	restored, _ := os.ReadFile(cfgPath)
	if string(restored) != orig {
		t.Fatalf("restored:\n%s\nwant:\n%s", restored, orig)
	}
}

func TestApplyRestoreCodex_PrevFalseAndManualGuard(t *testing.T) {
	const orig = `[features]
  respect_system_proxy = false # keep note
`
	dir := t.TempDir()
	codexDir := filepath.Join(dir, ".codex")
	_ = os.MkdirAll(codexDir, 0o700)
	cfgPath := filepath.Join(codexDir, "config.toml")
	_ = os.WriteFile(cfgPath, []byte(orig), 0o600)
	backup := filepath.Join(dir, "backup")

	if err := ApplyCodex(cfgPath, backup); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(cfgPath)
	if string(got) != "[features]\n  respect_system_proxy = true # keep note\n" {
		t.Fatalf("updated = %q", got)
	}
	if err := RestoreCodex(cfgPath, backup); err != nil {
		t.Fatal(err)
	}
	restored, _ := os.ReadFile(cfgPath)
	if string(restored) != orig {
		t.Fatalf("restored = %q, want %q", restored, orig)
	}

	// Already true -> no-op, no backup written.
	dir2 := t.TempDir()
	codexDir2 := filepath.Join(dir2, ".codex")
	_ = os.MkdirAll(codexDir2, 0o700)
	cfg2 := filepath.Join(codexDir2, "config.toml")
	_ = os.WriteFile(cfg2, []byte("[features]\nrespect_system_proxy = true\n"), 0o600)
	backup2 := filepath.Join(dir2, "backup")
	if err := ApplyCodex(cfg2, backup2); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(backup2); !os.IsNotExist(err) {
		t.Fatal("backup created when already true")
	}

	// User manually edits to false -> RestoreCodex must not clobber.
	if err := ApplyCodex(cfgPath, backup); err != nil {
		t.Fatal(err)
	}
	const manual = "[features]\nrespect_system_proxy = false\nother = 1\n"
	_ = os.WriteFile(cfgPath, []byte(manual), 0o600)
	if err := RestoreCodex(cfgPath, backup); err != nil {
		t.Fatal(err)
	}
	after, _ := os.ReadFile(cfgPath)
	if string(after) != manual {
		t.Fatalf("RestoreCodex clobbered manual edit: %q", after)
	}
}

func TestApplyRestoreGemini(t *testing.T) {
	// Missing ~/.gemini does not create dir.
	dir := t.TempDir()
	gemDir := filepath.Join(dir, "home", ".gemini")
	envPath := filepath.Join(gemDir, ".env")
	backup := filepath.Join(dir, "backup")

	if err := ApplyGemini(envPath, testProxyURL, backup); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(gemDir); !os.IsNotExist(err) {
		t.Fatal(".gemini created when missing")
	}

	// Missing .env inside existing ~/.gemini -> create & remove on restore.
	_ = os.MkdirAll(gemDir, 0o700)
	if err := ApplyGemini(envPath, testProxyURL, backup); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(envPath)
	if string(got) != "HTTPS_PROXY="+testProxyURL+"\n" {
		t.Fatalf("created .env = %q", got)
	}
	if err := RestoreGemini(envPath, backup); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(envPath); !os.IsNotExist(err) {
		t.Fatal("created .env not removed")
	}

	// Existing .env with export HTTPS_PROXY and other keys.
	const orig = "# comment\nFOO=bar\nexport HTTPS_PROXY=\"http://corp.example:3128\"\n"
	_ = os.WriteFile(envPath, []byte(orig), 0o640)
	if err := ApplyGemini(envPath, testProxyURL, backup); err != nil {
		t.Fatal(err)
	}
	got, _ = os.ReadFile(envPath)
	want := "# comment\nFOO=bar\nexport HTTPS_PROXY=" + testProxyURL + "\n"
	if string(got) != want {
		t.Fatalf("updated .env = %q, want %q", got, want)
	}
	fi, _ := os.Stat(envPath)
	if fi.Mode().Perm() != 0o640 {
		t.Fatalf("mode = %v, want 0640", fi.Mode().Perm())
	}
	origBak, _ := os.ReadFile(filepath.Join(backup, GeminiOrigName))
	if string(origBak) != orig {
		t.Fatalf("gemini.env.orig = %q", origBak)
	}

	// Idempotent second call.
	before := bytes.Clone(got)
	fi1, _ := os.Stat(envPath)
	time.Sleep(20 * time.Millisecond)
	if err := ApplyGemini(envPath, testProxyURL, backup); err != nil {
		t.Fatal(err)
	}
	fi2, _ := os.Stat(envPath)
	after, _ := os.ReadFile(envPath)
	if !bytes.Equal(before, after) || !fi1.ModTime().Equal(fi2.ModTime()) {
		t.Fatal("second ApplyGemini rewrote .env")
	}

	// Restore brings back exact original.
	if err := RestoreGemini(envPath, backup); err != nil {
		t.Fatal(err)
	}
	restored, _ := os.ReadFile(envPath)
	if string(restored) != orig {
		t.Fatalf("restored .env = %q, want %q", restored, orig)
	}

	// Manual edit guard: if user changed HTTPS_PROXY, RestoreGemini leaves it.
	_ = os.WriteFile(envPath, []byte("FOO=bar\n"), 0o600)
	if err := ApplyGemini(envPath, testProxyURL, backup); err != nil {
		t.Fatal(err)
	}
	const manual = "FOO=bar\nHTTPS_PROXY=http://manual:9999\n"
	_ = os.WriteFile(envPath, []byte(manual), 0o600)
	if err := RestoreGemini(envPath, backup); err != nil {
		t.Fatal(err)
	}
	afterManual, _ := os.ReadFile(envPath)
	if string(afterManual) != manual {
		t.Fatalf("RestoreGemini clobbered manual edit: %q", afterManual)
	}
}

func TestApplyRestoreAntigravity(t *testing.T) {
	// Missing Antigravity root dir does not create dir.
	dir := t.TempDir()
	agAppDir := filepath.Join(dir, "Antigravity")
	agDir := filepath.Join(agAppDir, "User")
	cfgPath := filepath.Join(agDir, "settings.json")
	backup := filepath.Join(dir, "backup")

	if err := ApplyAntigravity(cfgPath, testProxyURL, backup); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(agAppDir); !os.IsNotExist(err) {
		t.Fatal("Antigravity root dir created when missing")
	}

	// Missing settings.json inside existing Antigravity dir -> create & remove on restore.
	_ = os.MkdirAll(agDir, 0o700)
	if err := ApplyAntigravity(cfgPath, testProxyURL, backup); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	var obj map[string]any
	if err := json.Unmarshal(got, &obj); err != nil {
		t.Fatalf("invalid created settings.json: %v (%q)", err, got)
	}
	if obj["http.proxy"] != testProxyURL || obj["http.proxySupport"] != "override" {
		t.Fatalf("created settings = %#v", obj)
	}
	if err := RestoreAntigravity(cfgPath, backup); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(cfgPath); !os.IsNotExist(err) {
		t.Fatal("created settings.json not removed on restore")
	}

	// Existing settings.json preserves unrelated keys, restores prior proxy settings, and preserves mode.
	const orig = "{\n  \"editor.fontSize\": 14,\n  \"http.proxy\": \"http://corp.example:3128\",\n  \"http.proxySupport\": \"on\"\n}\n"
	_ = os.WriteFile(cfgPath, []byte(orig), 0o640)
	if err := ApplyAntigravity(cfgPath, testProxyURL, backup); err != nil {
		t.Fatal(err)
	}
	got, _ = os.ReadFile(cfgPath)
	obj = nil
	if err := json.Unmarshal(got, &obj); err != nil {
		t.Fatal(err)
	}
	if obj["http.proxy"] != testProxyURL || obj["http.proxySupport"] != "override" || obj["editor.fontSize"] != float64(14) {
		t.Fatalf("updated settings = %#v", obj)
	}
	fi, _ := os.Stat(cfgPath)
	if fi.Mode().Perm() != 0o640 {
		t.Fatalf("mode = %v, want 0640", fi.Mode().Perm())
	}
	origBak, _ := os.ReadFile(filepath.Join(backup, AntigravityOrigName))
	if string(origBak) != orig {
		t.Fatalf("%s = %q", AntigravityOrigName, origBak)
	}

	// Idempotent second call does not rewrite settings.json.
	before := bytes.Clone(got)
	old := time.Now().Add(-2 * time.Second).Truncate(time.Second)
	if err := os.Chtimes(cfgPath, old, old); err != nil {
		t.Fatal(err)
	}
	if err := ApplyAntigravity(cfgPath, testProxyURL, backup); err != nil {
		t.Fatal(err)
	}
	fi2, _ := os.Stat(cfgPath)
	after, _ := os.ReadFile(cfgPath)
	if !bytes.Equal(before, after) || !fi2.ModTime().Equal(old) {
		t.Fatal("second ApplyAntigravity rewrote settings.json")
	}

	// Restore brings back exact original bytes.
	if err := RestoreAntigravity(cfgPath, backup); err != nil {
		t.Fatal(err)
	}
	restored, _ := os.ReadFile(cfgPath)
	if string(restored) != orig {
		t.Fatalf("restored settings.json = %q, want %q", restored, orig)
	}

	// Manual edit guard: if user changed http.proxy, RestoreAntigravity leaves it untouched.
	_ = os.WriteFile(cfgPath, []byte("{\"editor.fontSize\": 14}\n"), 0o600)
	if err := ApplyAntigravity(cfgPath, testProxyURL, backup); err != nil {
		t.Fatal(err)
	}
	const manual = "{\"editor.fontSize\": 14, \"http.proxy\": \"http://manual:9999\", \"http.proxySupport\": \"override\"}\n"
	_ = os.WriteFile(cfgPath, []byte(manual), 0o600)
	if err := RestoreAntigravity(cfgPath, backup); err != nil {
		t.Fatal(err)
	}
	afterManual, _ := os.ReadFile(cfgPath)
	if string(afterManual) != manual {
		t.Fatalf("RestoreAntigravity clobbered manual edit: %q", afterManual)
	}

	// Invalid JSON leaves file untouched and returns an error.
	_ = os.RemoveAll(backup)
	const broken = "{broken json"
	_ = os.WriteFile(cfgPath, []byte(broken), 0o600)
	if err := ApplyAntigravity(cfgPath, testProxyURL, backup); err == nil {
		t.Fatal("expected error on invalid JSON settings.json")
	}
	afterBroken, _ := os.ReadFile(cfgPath)
	if string(afterBroken) != broken {
		t.Fatalf("invalid JSON clobbered: %q", afterBroken)
	}
}
