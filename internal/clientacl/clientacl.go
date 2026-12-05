// Package clientacl stores persistent per-client block state and human
// labels for the server proxy in clients.json.
package clientacl

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"
)

// FileName is the persistent per-client ACL file name inside the server state dir.
const FileName = "clients.json"

const maxLabelRunes = 40

// Entry holds the persisted ACL state and optional label for one client peer.
type Entry struct {
	IP        string    `json:"ip"`
	ExtraIPs  []string  `json:"extra_ips,omitempty"`
	Blocked   bool      `json:"blocked,omitempty"`
	Label     string    `json:"label,omitempty"`
	UpdatedAt time.Time `json:"updated_at"`
}

type fileData struct {
	Version int              `json:"version"`
	Clients map[string]Entry `json:"clients"`
}

// Store manages per-client blocks and labels safely across goroutines.
type Store struct {
	path string
	now  func() time.Time

	mu         sync.RWMutex
	entries    map[string]Entry
	blockedSet map[string]bool
}

func newStore(path string) *Store {
	return &Store{
		path:       path,
		now:        time.Now,
		entries:    make(map[string]Entry),
		blockedSet: make(map[string]bool),
	}
}

func normalizeIP(ip string) string {
	s := strings.TrimSpace(ip)
	if s == "" {
		return ""
	}
	if a, err := netip.ParseAddr(s); err == nil {
		return a.Unmap().String()
	}
	return s
}

func mergeExtraIPs(primary string, existing, added []string) []string {
	seen := make(map[string]struct{}, len(existing)+len(added))
	for _, list := range [][]string{existing, added} {
		for _, raw := range list {
			n := normalizeIP(raw)
			if n == "" || n == primary {
				continue
			}
			seen[n] = struct{}{}
		}
	}
	if len(seen) == 0 {
		return nil
	}
	out := make([]string, 0, len(seen))
	for ip := range seen {
		out = append(out, ip)
	}
	sort.Strings(out)
	return out
}

func sanitizeLabel(label string) string {
	cleaned := strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, label)
	cleaned = strings.TrimSpace(cleaned)
	runes := []rune(cleaned)
	if len(runes) > maxLabelRunes {
		cleaned = strings.TrimSpace(string(runes[:maxLabelRunes]))
	}
	return cleaned
}

func cloneEntry(e Entry) Entry {
	c := e
	if len(e.ExtraIPs) > 0 {
		c.ExtraIPs = append([]string(nil), e.ExtraIPs...)
	}
	return c
}

func cloneEntries(src map[string]Entry) map[string]Entry {
	dst := make(map[string]Entry, len(src))
	for k, v := range src {
		dst[k] = cloneEntry(v)
	}
	return dst
}

func (s *Store) rebuildBlockedLocked() {
	bs := make(map[string]bool)
	for _, e := range s.entries {
		if !e.Blocked {
			continue
		}
		if ip := normalizeIP(e.IP); ip != "" {
			bs[ip] = true
		}
		for _, ex := range e.ExtraIPs {
			if ip := normalizeIP(ex); ip != "" {
				bs[ip] = true
			}
		}
	}
	s.blockedSet = bs
}

// Load reads clients.json from path. A missing file returns an empty store
// and nil error. A corrupt file returns an empty store alongside the error.
func Load(path string) (*Store, error) {
	s := newStore(path)
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return s, err
	}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return s, fmt.Errorf("%s: expected JSON object", path)
	}
	var fd fileData
	if err := json.Unmarshal(trimmed, &fd); err != nil {
		return s, fmt.Errorf("%s: %w", path, err)
	}
	for k, e := range fd.Clients {
		ip := normalizeIP(e.IP)
		if ip == "" {
			ip = normalizeIP(k)
		}
		if ip == "" {
			continue
		}
		e.IP = ip
		e.ExtraIPs = mergeExtraIPs(ip, e.ExtraIPs, nil)
		e.Label = sanitizeLabel(e.Label)
		if !e.Blocked && e.Label == "" {
			continue
		}
		s.entries[ip] = e
	}
	s.rebuildBlockedLocked()
	return s, nil
}

// IsBlocked reports whether ip is currently blocked.
func (s *Store) IsBlocked(ip string) bool {
	if s == nil {
		return false
	}
	norm := normalizeIP(ip)
	if norm == "" {
		return false
	}
	s.mu.RLock()
	blocked := s.blockedSet[norm]
	s.mu.RUnlock()
	return blocked
}

func (s *Store) persistLocked() error {
	if s.path == "" {
		return nil
	}
	fd := fileData{
		Version: 1,
		Clients: cloneEntries(s.entries),
	}
	data, err := json.MarshalIndent(fd, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomic(s.path, append(data, '\n'), 0o600)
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

// SetBlocked updates the block state for primaryIP (and its ExtraIPs),
// preserving any Label. When !blocked and Label is empty, the entry is deleted.
func (s *Store) SetBlocked(primaryIP string, extraIPs []string, blocked bool) error {
	ip := normalizeIP(primaryIP)
	if ip == "" {
		return errors.New("clientacl: empty primary IP")
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	prev := cloneEntries(s.entries)
	e := s.entries[ip]
	e.IP = ip
	e.ExtraIPs = mergeExtraIPs(ip, e.ExtraIPs, extraIPs)
	e.Blocked = blocked
	e.UpdatedAt = s.now()
	if !e.Blocked && e.Label == "" {
		delete(s.entries, ip)
	} else {
		s.entries[ip] = e
	}
	s.rebuildBlockedLocked()
	if err := s.persistLocked(); err != nil {
		s.entries = prev
		s.rebuildBlockedLocked()
		return err
	}
	return nil
}

// SetLabel updates the human label for primaryIP (and its ExtraIPs),
// preserving Blocked. When !Blocked and the sanitized label is empty, the
// entry is deleted.
func (s *Store) SetLabel(primaryIP string, extraIPs []string, label string) error {
	ip := normalizeIP(primaryIP)
	if ip == "" {
		return errors.New("clientacl: empty primary IP")
	}
	clean := sanitizeLabel(label)
	s.mu.Lock()
	defer s.mu.Unlock()

	prev := cloneEntries(s.entries)
	e := s.entries[ip]
	e.IP = ip
	e.ExtraIPs = mergeExtraIPs(ip, e.ExtraIPs, extraIPs)
	e.Label = clean
	e.UpdatedAt = s.now()
	if !e.Blocked && e.Label == "" {
		delete(s.entries, ip)
	} else {
		s.entries[ip] = e
	}
	s.rebuildBlockedLocked()
	if err := s.persistLocked(); err != nil {
		s.entries = prev
		s.rebuildBlockedLocked()
		return err
	}
	return nil
}

// UnblockAll clears Blocked on all blocked entries while keeping non-empty
// labels, and deletes entries that have neither Blocked nor a Label.
func (s *Store) UnblockAll() (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	unblocked := 0
	for _, e := range s.entries {
		if e.Blocked {
			unblocked++
		}
	}
	if unblocked == 0 {
		return 0, nil
	}

	prev := cloneEntries(s.entries)
	now := s.now()
	for k, e := range s.entries {
		if !e.Blocked {
			continue
		}
		e.Blocked = false
		e.UpdatedAt = now
		if e.Label == "" {
			delete(s.entries, k)
		} else {
			s.entries[k] = e
		}
	}
	s.rebuildBlockedLocked()
	if err := s.persistLocked(); err != nil {
		s.entries = prev
		s.rebuildBlockedLocked()
		return 0, err
	}
	return unblocked, nil
}

// Snapshot returns a deep copy of all persisted entries keyed by primary IP.
func (s *Store) Snapshot() map[string]Entry {
	if s == nil {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return cloneEntries(s.entries)
}

// BlockedCount returns the number of blocked client entries.
func (s *Store) BlockedCount() int {
	if s == nil {
		return 0
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	n := 0
	for _, e := range s.entries {
		if e.Blocked {
			n++
		}
	}
	return n
}
