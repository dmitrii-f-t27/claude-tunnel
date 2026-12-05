// Package bridge implements HTTPS/WebSocket relay transports so clients in
// restricted networks can reach the home server even when direct Tailscale UDP
// or DERP paths are blocked.
package bridge

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

// FileName is the JSON file name for saved bridge configurations.
const FileName = "bridges.json"

// Bridge describes a single HTTPS/WebSocket relay endpoint.
type Bridge struct {
	Name    string `json:"name"`
	URL     string `json:"url"`
	Secret  string `json:"secret"`
	Enabled bool   `json:"enabled"`
}

type rawBridge struct {
	Name    string `json:"name"`
	URL     string `json:"url"`
	Secret  string `json:"secret"`
	Enabled *bool  `json:"enabled"`
}

type rawBridgeEnvelope struct {
	Bridges json.RawMessage `json:"bridges"`
	Name    string          `json:"name"`
	URL     string          `json:"url"`
	Secret  string          `json:"secret"`
	Enabled *bool           `json:"enabled"`
}

// DetectProviderName guesses a human-friendly cloud provider label from rawURL.
func DetectProviderName(rawURL string) string {
	s := strings.TrimSpace(rawURL)
	if s == "" {
		return ""
	}
	u, err := url.Parse(s)
	if err != nil || u.Hostname() == "" {
		if !strings.Contains(s, "://") {
			if u2, err2 := url.Parse("https://" + s); err2 == nil && u2.Hostname() != "" {
				u = u2
			}
		}
	}
	if u == nil {
		return s
	}
	host := u.Hostname()
	if host == "" {
		return s
	}
	lower := strings.ToLower(host)
	switch {
	case hostMatchesSuffix(lower, "yandexcloud.net", "yandex.net", "yandex.ru", "ya.ru") ||
		strings.Contains(lower, "yandex"):
		return "Yandex Cloud"
	case hostMatchesSuffix(lower, "vk.com", "vk.ru", "mail.ru", "vkcs.ru", "mcs.mail.ru") ||
		strings.Contains(lower, "vkcloud"):
		return "VK Cloud"
	default:
		return host
	}
}

func hostMatchesSuffix(host string, suffixes ...string) bool {
	for _, s := range suffixes {
		if host == s || strings.HasSuffix(host, "."+s) {
			return true
		}
	}
	return false
}

// NormalizeURL validates and canonicalizes a bridge URL to https://host[:port][/path].
func NormalizeURL(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", errors.New("bridge: empty URL")
	}
	if strings.ContainsAny(s, " \t\r\n") {
		return "", errors.New("bridge: URL contains whitespace")
	}
	u, err := url.Parse(s)
	if err != nil {
		return "", errors.New("bridge: invalid URL")
	}
	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "https", "wss":
		u.Scheme = "https"
	default:
		return "", errors.New("bridge: unsupported URL scheme (need https:// or wss://)")
	}
	if u.Hostname() == "" {
		return "", errors.New("bridge: missing host in URL")
	}
	u.User = nil
	u.RawQuery = ""
	u.ForceQuery = false
	u.Fragment = ""
	u.RawFragment = ""
	u.Path = strings.TrimRight(u.Path, "/")
	u.RawPath = ""
	return u.String(), nil
}

// GenerateSecret generates a 192-bit URL-safe secret (32 characters, base64url).
func GenerateSecret() (string, error) {
	var buf [24]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", fmt.Errorf("bridge: generate secret: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(buf[:]), nil
}

func validateSecret(secret string) error {
	if len(secret) < 8 {
		return errors.New("bridge: secret must be at least 8 characters")
	}
	if strings.ContainsAny(secret, " \t\r\n") {
		return errors.New("bridge: secret must not contain whitespace")
	}
	return nil
}

func normalizeBridge(rb rawBridge) (Bridge, error) {
	u, err := NormalizeURL(rb.URL)
	if err != nil {
		return Bridge{}, err
	}
	if err := validateSecret(rb.Secret); err != nil {
		return Bridge{}, err
	}
	enabled := true
	if rb.Enabled != nil {
		enabled = *rb.Enabled
	}
	name := strings.TrimSpace(rb.Name)
	if name == "" {
		name = DetectProviderName(u)
	}
	return Bridge{
		Name:    name,
		URL:     u,
		Secret:  rb.Secret,
		Enabled: enabled,
	}, nil
}

func normalizeBridgeStruct(b Bridge) (Bridge, error) {
	u, err := NormalizeURL(b.URL)
	if err != nil {
		return Bridge{}, err
	}
	if err := validateSecret(b.Secret); err != nil {
		return Bridge{}, err
	}
	name := strings.TrimSpace(b.Name)
	if name == "" {
		name = DetectProviderName(u)
	}
	return Bridge{
		Name:    name,
		URL:     u,
		Secret:  b.Secret,
		Enabled: b.Enabled,
	}, nil
}

func parseBridgeJSON(data []byte, allowEmpty bool) ([]Bridge, error) {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" {
		return nil, errors.New("bridge: empty JSON")
	}
	var raws []rawBridge
	if strings.HasPrefix(trimmed, "[") {
		if err := json.Unmarshal([]byte(trimmed), &raws); err != nil {
			return nil, fmt.Errorf("bridge: decode JSON array: %w", err)
		}
	} else if strings.HasPrefix(trimmed, "{") {
		var env rawBridgeEnvelope
		if err := json.Unmarshal([]byte(trimmed), &env); err != nil {
			return nil, fmt.Errorf("bridge: decode JSON object: %w", err)
		}
		if len(env.Bridges) > 0 {
			if err := json.Unmarshal(env.Bridges, &raws); err != nil {
				return nil, fmt.Errorf("bridge: decode bridges list: %w", err)
			}
		} else {
			raws = []rawBridge{{
				Name:    env.Name,
				URL:     env.URL,
				Secret:  env.Secret,
				Enabled: env.Enabled,
			}}
		}
	} else {
		return nil, errors.New("bridge: invalid JSON")
	}

	if len(raws) == 0 {
		if allowEmpty {
			return []Bridge{}, nil
		}
		return nil, errors.New("bridge: no bridges found")
	}
	out := make([]Bridge, 0, len(raws))
	for _, rb := range raws {
		b, err := normalizeBridge(rb)
		if err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return dedupeBridges(out), nil
}

func decodeSharePayload(encoded string) ([]byte, error) {
	if encoded == "" {
		return nil, errors.New("bridge: empty ctbridge payload")
	}
	if strings.Contains(encoded, "=") {
		if b, err := base64.URLEncoding.DecodeString(encoded); err == nil {
			return b, nil
		}
		return base64.RawURLEncoding.DecodeString(strings.TrimRight(encoded, "="))
	}
	if b, err := base64.RawURLEncoding.DecodeString(encoded); err == nil {
		return b, nil
	}
	return base64.URLEncoding.DecodeString(encoded)
}

func extractShareTokens(text string) []string {
	var tokens []string
	const prefix = "ctbridge://"
	rest := text
	for {
		idx := strings.Index(rest, prefix)
		if idx < 0 {
			break
		}
		after := rest[idx+len(prefix):]
		end := 0
		for end < len(after) {
			c := after[end]
			isB64URL := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '='
			if !isB64URL {
				break
			}
			end++
		}
		tokens = append(tokens, after[:end])
		rest = after[end:]
	}
	return tokens
}

// ParseInput parses bridge configurations from a ctbridge:// link (standalone
// or inside multi-line helper text), raw JSON, or line-separated URL#secret lines.
func ParseInput(text string) ([]Bridge, error) {
	trimmed := strings.TrimSpace(text)
	if trimmed == "" {
		return nil, errors.New("bridge: empty input")
	}

	if strings.Contains(trimmed, "ctbridge://") {
		tokens := extractShareTokens(trimmed)
		var out []Bridge
		for _, tok := range tokens {
			rawJSON, err := decodeSharePayload(tok)
			if err != nil {
				return nil, errors.New("bridge: invalid ctbridge:// payload")
			}
			parsed, err := parseBridgeJSON(rawJSON, false)
			if err != nil {
				return nil, err
			}
			out = Merge(out, parsed)
		}
		if len(out) == 0 {
			return nil, errors.New("bridge: no bridges in share link")
		}
		return out, nil
	}

	if strings.HasPrefix(trimmed, "[") || strings.HasPrefix(trimmed, "{") {
		return parseBridgeJSON([]byte(trimmed), false)
	}

	var out []Bridge
	for _, rawLine := range strings.Split(trimmed, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		hash := strings.IndexByte(line, '#')
		if hash < 0 {
			return nil, errors.New("bridge: expected https://host#secret or ctbridge:// link")
		}
		rawURL := strings.TrimSpace(line[:hash])
		secret := strings.TrimSpace(line[hash+1:])
		b, err := normalizeBridge(rawBridge{
			URL:    rawURL,
			Secret: secret,
		})
		if err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	if len(out) == 0 {
		return nil, errors.New("bridge: no bridges found")
	}
	return dedupeBridges(out), nil
}

// EncodeShareLink encodes all enabled bridges into a ctbridge:// link.
func EncodeShareLink(bridges []Bridge) (string, error) {
	var enabled []Bridge
	for _, b := range dedupeBridges(bridges) {
		if !b.Enabled {
			continue
		}
		norm, err := normalizeBridgeStruct(b)
		if err != nil {
			return "", err
		}
		enabled = append(enabled, norm)
	}
	if len(enabled) == 0 {
		return "", errors.New("bridge: no enabled bridges to share")
	}
	payload, err := json.Marshal(enabled)
	if err != nil {
		return "", fmt.Errorf("bridge: encode share link: %w", err)
	}
	return "ctbridge://" + base64.RawURLEncoding.EncodeToString(payload), nil
}

// LoadFile loads bridges from a JSON file on disk.
func LoadFile(path string) ([]Bridge, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(string(data)) == "" {
		return []Bridge{}, nil
	}
	return parseBridgeJSON(data, true)
}

// SaveFile atomically writes bridges to path with 0600 permissions.
func SaveFile(path string, bridges []Bridge) error {
	clean := make([]Bridge, 0, len(bridges))
	for _, b := range dedupeBridges(bridges) {
		norm, err := normalizeBridgeStruct(b)
		if err != nil {
			return err
		}
		clean = append(clean, norm)
	}
	data, err := json.MarshalIndent(clean, "", "  ")
	if err != nil {
		return fmt.Errorf("bridge: marshal config: %w", err)
	}
	data = append(data, '\n')

	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("bridge: mkdir %s: %w", dir, err)
	}
	tmp, err := os.CreateTemp(dir, ".bridges-*.tmp")
	if err != nil {
		return fmt.Errorf("bridge: temp file: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("bridge: chmod temp: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("bridge: write temp: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("bridge: close temp: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("bridge: rename %s: %w", path, err)
	}
	cleanup = false
	return nil
}

func dedupeBridges(in []Bridge) []Bridge {
	return Merge(nil, in)
}

// Merge merges bundled and user bridge lists, deduplicating by normalized URL
// so user entries override bundled ones with the same URL.
func Merge(bundled, user []Bridge) []Bridge {
	out := make([]Bridge, 0, len(bundled)+len(user))
	index := make(map[string]int, len(bundled)+len(user))

	add := func(b Bridge) {
		key := b.URL
		if norm, err := NormalizeURL(b.URL); err == nil {
			b.URL = norm
			key = norm
		} else {
			return
		}
		if validateSecret(b.Secret) != nil {
			return
		}
		if strings.TrimSpace(b.Name) == "" {
			b.Name = DetectProviderName(b.URL)
		}
		if idx, exists := index[key]; exists {
			out[idx] = b
			return
		}
		index[key] = len(out)
		out = append(out, b)
	}

	for _, b := range bundled {
		add(b)
	}
	for _, b := range user {
		add(b)
	}
	return out
}
