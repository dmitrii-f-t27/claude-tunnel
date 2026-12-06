// Package appcfg manages per-app tunnel selection state (apps.json),
// domain-to-app classification, and reversible proxy config updates for
// Codex CLI (~/.codex/config.toml) and Gemini CLI (~/.gemini/.env).
package appcfg

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"claude-tunnel/internal/rules"
)

const (
	// AppsFileName is the persistent per-app tunnel bitmask JSON file name.
	AppsFileName = "apps.json"

	// CodexOrigName and CodexRecordName are the backup artifacts for Codex config.toml.
	CodexOrigName   = "codex-config.toml.orig"
	CodexRecordName = "codex-config.json"

	// GeminiOrigName and GeminiRecordName are the backup artifacts for Gemini .env.
	GeminiOrigName   = "gemini.env.orig"
	GeminiRecordName = "gemini-env.json"

	// AntigravityOrigName and AntigravityRecordName are the backup artifacts
	// for Antigravity desktop User/settings.json.
	AntigravityOrigName   = "antigravity-settings.json.orig"
	AntigravityRecordName = "antigravity-settings.json"

	codexKey = "respect_system_proxy"
	envProxy = "HTTPS_PROXY"
)

type appsJSON struct {
	Chrome       bool  `json:"chrome"`
	Comet        bool  `json:"comet"`
	BrowserClaw  bool  `json:"browserclaw"`
	BrowserOS    bool  `json:"browseros"`
	BrowserOSNeo bool  `json:"browseros_neo"`
	Firefox      bool  `json:"firefox"`
	Antigravity  bool  `json:"antigravity"`
	Orca         *bool `json:"orca"`
	Claude       bool  `json:"claude"`
	Codex        bool  `json:"codex"`
	ChatGPT      bool  `json:"chatgpt"`
	Gemini       bool  `json:"gemini"`
}

func maskToJSON(mask uint32) appsJSON {
	orcaOn := mask&rules.AppOrca != 0
	return appsJSON{
		Chrome:       mask&rules.AppChrome != 0,
		Comet:        mask&rules.AppComet != 0,
		BrowserClaw:  mask&rules.AppBrowserClaw != 0,
		BrowserOS:    mask&rules.AppBrowserOS != 0,
		BrowserOSNeo: mask&rules.AppBrowserOSNeo != 0,
		Firefox:      mask&rules.AppFirefox != 0,
		Antigravity:  mask&rules.AppAntigravity != 0,
		Orca:         &orcaOn,
		Claude:       mask&rules.AppClaude != 0,
		Codex:        mask&rules.AppCodex != 0,
		ChatGPT:      mask&rules.AppChatGPT != 0,
		Gemini:       mask&rules.AppGemini != 0,
	}
}

func jsonToMask(a appsJSON) uint32 {
	var mask uint32
	if a.Chrome {
		mask |= rules.AppChrome
	}
	if a.Comet {
		mask |= rules.AppComet
	}
	if a.BrowserClaw {
		mask |= rules.AppBrowserClaw
	}
	if a.BrowserOS {
		mask |= rules.AppBrowserOS
	}
	if a.BrowserOSNeo {
		mask |= rules.AppBrowserOSNeo
	}
	if a.Firefox {
		mask |= rules.AppFirefox
	}
	if a.Antigravity {
		mask |= rules.AppAntigravity
	}
	if a.Orca == nil || *a.Orca {
		mask |= rules.AppOrca
	}
	if a.Claude {
		mask |= rules.AppClaude
	}
	if a.Codex {
		mask |= rules.AppCodex
	}
	if a.ChatGPT {
		mask |= rules.AppChatGPT
	}
	if a.Gemini {
		mask |= rules.AppGemini
	}
	return mask & rules.AppAll
}

// LoadMask reads the per-app bitmask from path. If the file does not exist,
// it returns rules.AppDefault without error.
func LoadMask(path string) (uint32, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return rules.AppDefault, nil
	}
	if err != nil {
		return 0, err
	}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return 0, fmt.Errorf("%s: expected JSON object", path)
	}
	var a appsJSON
	if err := json.Unmarshal(trimmed, &a); err != nil {
		return 0, fmt.Errorf("%s: %w", path, err)
	}
	return jsonToMask(a), nil
}

// SaveMask atomically writes mask as explicit booleans to path with mode 0600.
func SaveMask(path string, mask uint32) error {
	data, err := json.MarshalIndent(maskToJSON(mask&rules.AppAll), "", "  ")
	if err != nil {
		return err
	}
	return writeAtomic(path, append(data, '\n'), 0o600)
}

var (
	claudeDomains = []string{
		"claude.ai",
		"claude.com",
		"anthropic.com",
	}
	orcaDomains = []string{
		"orca.dev",
		"onorca.dev",
	}
	antigravityDomains = []string{
		"antigravity.google",
		"antigravity.google.com",
		"daily-cloudcode-pa.googleapis.com",
		"daily-cloudcode-pa.sandbox.googleapis.com",
		"cloudcode-pa.googleapis.com",
		"aicode.googleapis.com",
		"businessaicode.googleapis.com",
		"autopush-aicode.sandbox.googleapis.com",
		"aiplatform.googleapis.com",
	}
	codexDomains = []string{
		"codex-cloud-backend.chatgpt.com",
		"codex-portals.api.openai.com",
	}
	chatgptDomains = []string{
		"chatgpt.com",
		"openai.com",
		"oaistatic.com",
		"oaiusercontent.com",
	}
	geminiDomains = []string{
		"gemini.google.com",
		"aistudio.google.com",
		"makersuite.google.com",
		"generativelanguage.googleapis.com",
		"alkalimakersuite-pa.clients6.google.com",
		"bard.google.com",
	}
)

func hostMatchesAny(normHost string, domains []string) bool {
	if normHost == "" {
		return false
	}
	for _, d := range domains {
		if normHost == d || strings.HasSuffix(normHost, "."+d) {
			return true
		}
	}
	return false
}

// DomainAppMask returns the bitmask of apps associated with host.
// It normalizes host to lowercase, trims one trailing dot, and matches exact
// domain or "." + domain. Shared subdomains (e.g. codex-cloud-backend.chatgpt.com)
// set all matching bits.
func DomainAppMask(host string) uint32 {
	var mask uint32
	h := strings.TrimSuffix(strings.ToLower(host), ".")
	if hostMatchesAny(h, claudeDomains) {
		mask |= rules.AppClaude
	}
	if hostMatchesAny(h, orcaDomains) {
		mask |= rules.AppOrca
	}
	if hostMatchesAny(h, antigravityDomains) {
		mask |= rules.AppAntigravity
	}
	if hostMatchesAny(h, codexDomains) {
		mask |= rules.AppCodex
	}
	if hostMatchesAny(h, chatgptDomains) {
		mask |= rules.AppChatGPT
	}
	if hostMatchesAny(h, geminiDomains) {
		mask |= rules.AppGemini
	}
	return mask
}

// realPath follows symlinks on path or, if path does not exist yet, its parent dir.
func realPath(path string) string {
	if p, err := filepath.EvalSymlinks(path); err == nil {
		return p
	}
	if dir, err := filepath.EvalSymlinks(filepath.Dir(path)); err == nil {
		return filepath.Join(dir, filepath.Base(path))
	}
	return path
}

func checkParentExists(path string) (bool, error) {
	dir := filepath.Dir(path)
	fi, err := os.Stat(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !fi.IsDir() {
		return false, fmt.Errorf("%s is not a directory", dir)
	}
	return true, nil
}

func writeAtomic(path string, data []byte, mode fs.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Chmod(mode); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func writeNew(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func splitLines(data []byte) (lines []string, trailingNL bool, crlf bool) {
	if len(data) == 0 {
		return nil, false, false
	}
	crlf = bytes.Contains(data, []byte("\r\n"))
	s := strings.ReplaceAll(string(data), "\r\n", "\n")
	if strings.HasSuffix(s, "\n") {
		trailingNL = true
		s = s[:len(s)-1]
	}
	if s == "" && !trailingNL {
		return nil, false, crlf
	}
	return strings.Split(s, "\n"), trailingNL, crlf
}

func joinLines(lines []string, trailingNL, crlf bool) []byte {
	sep := "\n"
	if crlf {
		sep = "\r\n"
	}
	var b strings.Builder
	for i, l := range lines {
		if i > 0 {
			b.WriteString(sep)
		}
		b.WriteString(l)
	}
	if trailingNL && len(lines) > 0 {
		b.WriteString(sep)
	}
	return []byte(b.String())
}

func allBlank(lines []string) bool {
	for _, l := range lines {
		if strings.TrimSpace(l) != "" {
			return false
		}
	}
	return true
}

// ---------------------------------------------------------------- Codex TOML

type codexRecord struct {
	FileExisted    bool   `json:"file_existed"`
	SectionExisted bool   `json:"section_existed"`
	AddedBlank     bool   `json:"added_blank,omitempty"`
	HadPrev        bool   `json:"had_prev"`
	PrevLine       string `json:"prev_line,omitempty"`
}

type tomlFeaturesInfo struct {
	featuresIdx int // -1 if absent
	featuresEnd int // exclusive line index of [features] block
	rspIdx      int // -1 if absent in [features]
	rspVal      string
}

// stripTOMLComment returns the portion of line before any unquoted '#'
// along with the comment suffix (including leading whitespace before '#').
func stripTOMLComment(line string) (code, comment string) {
	inSingle := false
	inDouble := false
	escaped := false
	for i := 0; i < len(line); i++ {
		c := line[i]
		if inDouble {
			if escaped {
				escaped = false
				continue
			}
			if c == '\\' {
				escaped = true
				continue
			}
			if c == '"' {
				inDouble = false
			}
			continue
		}
		if inSingle {
			if c == '\'' {
				inSingle = false
			}
			continue
		}
		switch c {
		case '"':
			inDouble = true
		case '\'':
			inSingle = true
		case '#':
			return line[:i], line[i:]
		}
	}
	return line, ""
}

// advanceTOMLState updates multiline string and bracket depth across a line
// that is not a table header.
func advanceTOMLState(line, mlQuote string, bracketDepth int) (string, int) {
	i := 0
	for i < len(line) {
		if mlQuote != "" {
			if strings.HasPrefix(line[i:], mlQuote) {
				i += len(mlQuote)
				mlQuote = ""
				continue
			}
			if mlQuote == `"""` && line[i] == '\\' && i+1 < len(line) {
				i += 2
				continue
			}
			i++
			continue
		}
		if strings.HasPrefix(line[i:], `"""`) {
			mlQuote = `"""`
			i += 3
			continue
		}
		if strings.HasPrefix(line[i:], `'''`) {
			mlQuote = `'''`
			i += 3
			continue
		}
		c := line[i]
		if c == '#' {
			break
		}
		if c == '"' {
			i++
			for i < len(line) {
				if line[i] == '\\' && i+1 < len(line) {
					i += 2
					continue
				}
				if line[i] == '"' {
					i++
					break
				}
				i++
			}
			continue
		}
		if c == '\'' {
			i++
			for i < len(line) {
				if line[i] == '\'' {
					i++
					break
				}
				i++
			}
			continue
		}
		if c == '[' {
			bracketDepth++
		} else if c == ']' && bracketDepth > 0 {
			bracketDepth--
		}
		i++
	}
	return mlQuote, bracketDepth
}

func parseTableHeader(trimmedCode string) (name string, isArray bool, ok bool) {
	if !strings.HasPrefix(trimmedCode, "[") || !strings.HasSuffix(trimmedCode, "]") {
		return "", false, false
	}
	if strings.HasPrefix(trimmedCode, "[[") && strings.HasSuffix(trimmedCode, "]]") {
		return strings.TrimSpace(trimmedCode[2 : len(trimmedCode)-2]), true, true
	}
	return strings.TrimSpace(trimmedCode[1 : len(trimmedCode)-1]), false, true
}

func inspectCodexTOML(lines []string) tomlFeaturesInfo {
	info := tomlFeaturesInfo{featuresIdx: -1, featuresEnd: len(lines), rspIdx: -1}
	inFeatures := false
	mlQuote := ""
	bracketDepth := 0

	for i, line := range lines {
		if mlQuote == "" && bracketDepth == 0 {
			code, _ := stripTOMLComment(line)
			trimmed := strings.TrimSpace(code)
			if strings.HasPrefix(trimmed, "[") {
				name, isArr, isHdr := parseTableHeader(trimmed)
				if inFeatures {
					info.featuresEnd = i
					inFeatures = false
				}
				if isHdr && !isArr && name == "features" && info.featuresIdx < 0 {
					info.featuresIdx = i
					inFeatures = true
				}
				continue
			}
			if inFeatures {
				if left, right, ok := strings.Cut(code, "="); ok && strings.TrimSpace(left) == codexKey {
					info.rspIdx = i
					info.rspVal = strings.TrimSpace(right)
				}
			}
		}
		mlQuote, bracketDepth = advanceTOMLState(line, mlQuote, bracketDepth)
	}
	if inFeatures {
		info.featuresEnd = len(lines)
	}
	return info
}

func rewriteCodexLineTrue(line string) string {
	code, comment := stripTOMLComment(line)
	indentLen := len(code) - len(strings.TrimLeft(code, " \t"))
	indent := code[:indentLen]
	trailStart := len(strings.TrimRight(code, " \t"))
	trail := code[trailStart:]
	if comment != "" && trail == "" {
		trail = " "
	}
	return indent + codexKey + " = true" + trail + comment
}

// ApplyCodex sets respect_system_proxy = true inside [features] in path.
// If filepath.Dir(path) (~/.codex) does not exist, it returns nil without
// creating the directory.
func ApplyCodex(path, backupDir string) error {
	path = realPath(path)
	ok, err := checkParentExists(path)
	if err != nil || !ok {
		return err
	}
	var lines []string
	var trailingNL, crlf bool
	exists := false
	mode := fs.FileMode(0o600)

	origData, err := os.ReadFile(path)
	if err == nil {
		exists = true
		fi, statErr := os.Stat(path)
		if statErr != nil {
			return statErr
		}
		mode = fi.Mode().Perm()
		lines, trailingNL, crlf = splitLines(origData)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}

	info := inspectCodexTOML(lines)
	if info.rspIdx >= 0 && info.rspVal == "true" {
		return nil
	}

	if err := os.MkdirAll(backupDir, 0o700); err != nil {
		return err
	}
	if exists {
		if err := writeNew(filepath.Join(backupDir, CodexOrigName), origData); err != nil && !errors.Is(err, fs.ErrExist) {
			return err
		}
	}

	var rec codexRecord
	switch {
	case info.featuresIdx < 0:
		addedBlank := len(lines) > 0 && strings.TrimSpace(lines[len(lines)-1]) != ""
		rec = codexRecord{FileExisted: exists, SectionExisted: false, AddedBlank: addedBlank, HadPrev: false}
		if addedBlank {
			lines = append(lines, "")
		}
		lines = append(lines, "[features]", codexKey+" = true")
		trailingNL = true
	case info.rspIdx < 0:
		rec = codexRecord{FileExisted: exists, SectionExisted: true, HadPrev: false}
		ins := info.featuresEnd
		for ins > info.featuresIdx+1 && strings.TrimSpace(lines[ins-1]) == "" {
			ins--
		}
		updated := make([]string, 0, len(lines)+1)
		updated = append(updated, lines[:ins]...)
		updated = append(updated, codexKey+" = true")
		updated = append(updated, lines[ins:]...)
		lines = updated
		trailingNL = true
	default:
		rec = codexRecord{
			FileExisted:    exists,
			SectionExisted: true,
			HadPrev:        true,
			PrevLine:       lines[info.rspIdx],
		}
		lines[info.rspIdx] = rewriteCodexLineTrue(lines[info.rspIdx])
	}

	recData, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return err
	}
	if err := writeAtomic(filepath.Join(backupDir, CodexRecordName), append(recData, '\n'), 0o600); err != nil {
		return err
	}
	return writeAtomic(path, joinLines(lines, trailingNL, crlf), mode)
}

// RestoreCodex reverses ApplyCodex when respect_system_proxy = true is still
// set in [features]. If the user changed or removed it manually, the file is
// left untouched.
func RestoreCodex(path, backupDir string) error {
	path = realPath(path)
	recPath := filepath.Join(backupDir, CodexRecordName)
	recData, err := os.ReadFile(recPath)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var rec codexRecord
	if err := json.Unmarshal(recData, &rec); err != nil {
		return fmt.Errorf("%s: %w", recPath, err)
	}

	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return os.Remove(recPath)
	}
	if err != nil {
		return err
	}
	fi, err := os.Stat(path)
	if err != nil {
		return err
	}
	lines, trailingNL, crlf := splitLines(data)
	info := inspectCodexTOML(lines)
	if info.rspIdx < 0 || info.rspVal != "true" {
		return os.Remove(recPath)
	}

	if rec.HadPrev {
		lines[info.rspIdx] = rec.PrevLine
	} else {
		lines = append(lines[:info.rspIdx], lines[info.rspIdx+1:]...)
		info.featuresEnd--
		if !rec.SectionExisted && allBlank(lines[info.featuresIdx+1:info.featuresEnd]) {
			start := info.featuresIdx
			end := info.featuresEnd
			if rec.AddedBlank && start > 0 && strings.TrimSpace(lines[start-1]) == "" {
				start--
			}
			lines = append(lines[:start], lines[end:]...)
		}
	}

	if !rec.FileExisted && allBlank(lines) {
		if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		return os.Remove(recPath)
	}
	if err := writeAtomic(path, joinLines(lines, trailingNL, crlf), fi.Mode().Perm()); err != nil {
		return err
	}
	return os.Remove(recPath)
}

type antigravityRecord struct {
	FileExisted    bool            `json:"file_existed"`
	ProxyURL       string          `json:"proxy_url"`
	HadPrevProxy   bool            `json:"had_prev_proxy"`
	PrevProxy      json.RawMessage `json:"prev_proxy,omitempty"`
	HadPrevSupport bool            `json:"had_prev_support"`
	PrevSupport    json.RawMessage `json:"prev_support,omitempty"`
}

func jsonStringValue(raw json.RawMessage) (string, bool) {
	if len(raw) == 0 {
		return "", false
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return "", false
	}
	return s, true
}

// ApplyAntigravity sets "http.proxy" and "http.proxySupport": "override" in
// Antigravity's User/settings.json only if the Antigravity root app directory
// exists. Original values and raw bytes are backed up reversibly.
func ApplyAntigravity(settingsPath, proxyURL, backupDir string) error {
	settingsPath = realPath(settingsPath)
	appDir := filepath.Dir(filepath.Dir(settingsPath))
	appFI, err := os.Stat(appDir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !appFI.IsDir() {
		return fmt.Errorf("%s is not a directory", appDir)
	}

	var exists bool
	var origData []byte
	var mode fs.FileMode = 0o600
	top := make(map[string]json.RawMessage)

	data, err := os.ReadFile(settingsPath)
	if err == nil {
		exists = true
		origData = data
		if st, serr := os.Stat(settingsPath); serr == nil {
			mode = st.Mode().Perm()
		}
		trimmed := bytes.TrimSpace(origData)
		if len(trimmed) > 0 {
			var parsed map[string]json.RawMessage
			if jerr := json.Unmarshal(trimmed, &parsed); jerr != nil || parsed == nil {
				return fmt.Errorf("%s: invalid JSON: %v", settingsPath, jerr)
			}
			top = parsed
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}

	curProxy, hasProxy := jsonStringValue(top["http.proxy"])
	curSup, hasSup := jsonStringValue(top["http.proxySupport"])
	if hasProxy && curProxy == proxyURL && hasSup && curSup == "override" {
		return nil
	}

	if err := os.MkdirAll(backupDir, 0o700); err != nil {
		return err
	}
	if exists {
		if err := writeNew(filepath.Join(backupDir, AntigravityOrigName), origData); err != nil && !errors.Is(err, fs.ErrExist) {
			return err
		}
	}

	recPath := filepath.Join(backupDir, AntigravityRecordName)
	var rec antigravityRecord
	if prevRecData, rerr := os.ReadFile(recPath); rerr == nil && json.Unmarshal(prevRecData, &rec) == nil {
		rec.ProxyURL = proxyURL
	} else {
		rec = antigravityRecord{
			FileExisted: exists,
			ProxyURL:    proxyURL,
		}
		if prev, ok := top["http.proxy"]; ok {
			rec.HadPrevProxy = true
			rec.PrevProxy = append(json.RawMessage(nil), prev...)
		}
		if prev, ok := top["http.proxySupport"]; ok {
			rec.HadPrevSupport = true
			rec.PrevSupport = append(json.RawMessage(nil), prev...)
		}
	}

	proxyJSON, err := json.Marshal(proxyURL)
	if err != nil {
		return err
	}
	supportJSON, err := json.Marshal("override")
	if err != nil {
		return err
	}
	top["http.proxy"] = json.RawMessage(proxyJSON)
	top["http.proxySupport"] = json.RawMessage(supportJSON)

	out, err := json.MarshalIndent(top, "", "  ")
	if err != nil {
		return err
	}
	recData, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return err
	}
	if err := writeAtomic(recPath, append(recData, '\n'), 0o600); err != nil {
		return err
	}
	return writeAtomic(settingsPath, append(out, '\n'), mode)
}

// RestoreAntigravity reverses ApplyAntigravity when "http.proxy" and
// "http.proxySupport" still hold our managed values, preserving manual edits.
func RestoreAntigravity(settingsPath, backupDir string) error {
	settingsPath = realPath(settingsPath)
	recPath := filepath.Join(backupDir, AntigravityRecordName)
	recData, err := os.ReadFile(recPath)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var rec antigravityRecord
	if err := json.Unmarshal(recData, &rec); err != nil {
		return fmt.Errorf("%s: %w", recPath, err)
	}

	data, err := os.ReadFile(settingsPath)
	if errors.Is(err, fs.ErrNotExist) {
		return os.Remove(recPath)
	}
	if err != nil {
		return err
	}
	fi, err := os.Stat(settingsPath)
	if err != nil {
		return err
	}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return os.Remove(recPath)
	}
	var top map[string]json.RawMessage
	if jerr := json.Unmarshal(trimmed, &top); jerr != nil || top == nil {
		return fmt.Errorf("%s: invalid JSON: %v", settingsPath, jerr)
	}

	curProxy, ok := jsonStringValue(top["http.proxy"])
	if !ok || curProxy != rec.ProxyURL {
		return os.Remove(recPath)
	}
	if rec.HadPrevProxy {
		top["http.proxy"] = rec.PrevProxy
	} else {
		delete(top, "http.proxy")
	}
	if curSup, ok := jsonStringValue(top["http.proxySupport"]); ok && curSup == "override" {
		if rec.HadPrevSupport {
			top["http.proxySupport"] = rec.PrevSupport
		} else {
			delete(top, "http.proxySupport")
		}
	}

	if !rec.FileExisted && len(top) == 0 {
		if err := os.Remove(settingsPath); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		return os.Remove(recPath)
	}
	out, err := json.MarshalIndent(top, "", "  ")
	if err != nil {
		return err
	}
	if err := writeAtomic(settingsPath, append(out, '\n'), fi.Mode().Perm()); err != nil {
		return err
	}
	return os.Remove(recPath)
}

// ---------------------------------------------------------------- Gemini .env

type geminiRecord struct {
	ProxyURL    string `json:"proxy_url"`
	FileExisted bool   `json:"file_existed"`
	HadPrev     bool   `json:"had_prev"`
	PrevLine    string `json:"prev_line,omitempty"`
}

func parseEnvProxyLine(line string) (indent string, hasExport bool, val string, ok bool) {
	trimmedLeft := strings.TrimLeft(line, " \t")
	indent = line[:len(line)-len(trimmedLeft)]
	if trimmedLeft == "" || strings.HasPrefix(trimmedLeft, "#") {
		return "", false, "", false
	}
	rest := trimmedLeft
	if strings.HasPrefix(rest, "export") && len(rest) > len("export") && (rest[len("export")] == ' ' || rest[len("export")] == '\t') {
		hasExport = true
		rest = strings.TrimLeft(rest[len("export"):], " \t")
	}
	k, v, hasEq := strings.Cut(rest, "=")
	if !hasEq || strings.TrimSpace(k) != envProxy {
		return "", false, "", false
	}
	v = strings.TrimLeft(v, " \t")
	if len(v) > 0 && (v[0] == '"' || v[0] == '\'') {
		q := v[0]
		var out strings.Builder
		for i := 1; i < len(v); i++ {
			if q == '"' && v[i] == '\\' && i+1 < len(v) {
				i++
				out.WriteByte(v[i])
				continue
			}
			if v[i] == q {
				return indent, hasExport, out.String(), true
			}
			out.WriteByte(v[i])
		}
		return indent, hasExport, out.String(), true
	}
	if idx := strings.IndexAny(v, "#"); idx >= 0 {
		// Unquoted '#' preceded by whitespace starts an inline comment.
		for j := 0; j < len(v); j++ {
			if v[j] == '#' && (j == 0 || v[j-1] == ' ' || v[j-1] == '\t') {
				v = v[:j]
				break
			}
		}
	}
	return indent, hasExport, strings.TrimSpace(v), true
}

func findLastEnvProxy(lines []string) (idx int, indent string, hasExport bool, val string, found bool) {
	idx = -1
	for i, line := range lines {
		ind, exp, v, ok := parseEnvProxyLine(line)
		if ok {
			idx, indent, hasExport, val, found = i, ind, exp, v, true
		}
	}
	return idx, indent, hasExport, val, found
}

// ApplyGemini sets HTTPS_PROXY=<proxyURL> in path (supporting optional export
// syntax). If filepath.Dir(path) (~/.gemini) does not exist, it returns nil
// without creating the directory.
func ApplyGemini(path, proxyURL, backupDir string) error {
	path = realPath(path)
	ok, err := checkParentExists(path)
	if err != nil || !ok {
		return err
	}
	var lines []string
	var trailingNL, crlf bool
	exists := false
	mode := fs.FileMode(0o600)

	origData, err := os.ReadFile(path)
	if err == nil {
		exists = true
		fi, statErr := os.Stat(path)
		if statErr != nil {
			return statErr
		}
		mode = fi.Mode().Perm()
		lines, trailingNL, crlf = splitLines(origData)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}

	idx, indent, hasExport, curVal, found := findLastEnvProxy(lines)
	if found && curVal == proxyURL {
		return nil
	}

	if err := os.MkdirAll(backupDir, 0o700); err != nil {
		return err
	}
	if exists {
		if err := writeNew(filepath.Join(backupDir, GeminiOrigName), origData); err != nil && !errors.Is(err, fs.ErrExist) {
			return err
		}
	}

	rec := geminiRecord{
		ProxyURL:    proxyURL,
		FileExisted: exists,
		HadPrev:     found,
	}
	if found {
		rec.PrevLine = lines[idx]
		prefix := indent
		if hasExport {
			prefix += "export "
		}
		lines[idx] = prefix + envProxy + "=" + proxyURL
	} else {
		lines = append(lines, envProxy+"="+proxyURL)
		trailingNL = true
	}

	recData, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return err
	}
	if err := writeAtomic(filepath.Join(backupDir, GeminiRecordName), append(recData, '\n'), 0o600); err != nil {
		return err
	}
	return writeAtomic(path, joinLines(lines, trailingNL, crlf), mode)
}

// RestoreGemini reverses ApplyGemini when HTTPS_PROXY still equals the
// proxyURL recorded by ApplyGemini.
func RestoreGemini(path, backupDir string) error {
	path = realPath(path)
	recPath := filepath.Join(backupDir, GeminiRecordName)
	recData, err := os.ReadFile(recPath)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var rec geminiRecord
	if err := json.Unmarshal(recData, &rec); err != nil {
		return fmt.Errorf("%s: %w", recPath, err)
	}

	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return os.Remove(recPath)
	}
	if err != nil {
		return err
	}
	fi, err := os.Stat(path)
	if err != nil {
		return err
	}
	lines, trailingNL, crlf := splitLines(data)
	idx, _, _, curVal, found := findLastEnvProxy(lines)
	if !found || curVal != rec.ProxyURL {
		return os.Remove(recPath)
	}

	if rec.HadPrev {
		lines[idx] = rec.PrevLine
	} else {
		lines = append(lines[:idx], lines[idx+1:]...)
	}

	if !rec.FileExisted && allBlank(lines) {
		if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		return os.Remove(recPath)
	}
	if err := writeAtomic(path, joinLines(lines, trailingNL, crlf), fi.Mode().Perm()); err != nil {
		return err
	}
	return os.Remove(recPath)
}
