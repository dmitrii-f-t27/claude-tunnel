// Package geoip resolves public peer and exit IP addresses to country, city,
// flag emoji, and ASN/org using asynchronous cached ipinfo lookups with
// Tailscale DERP region fallbacks.
package geoip

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"claude-tunnel/internal/rules"
)

const (
	defaultBaseURL = "https://ipinfo.io"
	selfCacheKey   = "self"

	peerCacheTTL   = 6 * time.Hour
	selfCacheTTL   = 30 * time.Minute
	negBackoffTTL  = 2 * time.Minute
	maxCacheSize   = 256
	fetchTimeout   = 5 * time.Second
	maxBodyBytes   = 64 << 10
	maxConcurrency = 2
)

// Info describes the geographic and network location of an IP or DERP relay.
type Info struct {
	IP          string
	CountryCode string
	CountryName string
	Flag        string
	City        string
	Region      string
	Org         string
	Source      string // "geoip", "tailscale", or "derp"
}

func parsePublicAddr(raw string) (netip.Addr, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return netip.Addr{}, false
	}
	if host, _, err := net.SplitHostPort(s); err == nil {
		s = host
	}
	s = strings.TrimSuffix(strings.TrimPrefix(s, "["), "]")
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, false
	}
	a = a.Unmap()
	if !rules.AddrAllowed(a) {
		return netip.Addr{}, false
	}
	return a, true
}

// IsPublicIP reports whether ip parses as a public global IP address.
func IsPublicIP(ip string) bool {
	_, ok := parsePublicAddr(ip)
	return ok
}

// ExtractPublicIP returns the first public IP from curAddr (preferred), else
// from addrs (preferring IPv4 over IPv6). Loopback, RFC1918, CGNAT, Tailscale
// ULA, link-local, and multicast addresses are rejected via rules.AddrAllowed.
func ExtractPublicIP(curAddr string, addrs []string) string {
	if a, ok := parsePublicAddr(curAddr); ok {
		return a.String()
	}
	var firstV6 string
	for _, raw := range addrs {
		a, ok := parsePublicAddr(raw)
		if !ok {
			continue
		}
		if a.Is4() {
			return a.String()
		}
		if firstV6 == "" {
			firstV6 = a.String()
		}
	}
	return firstV6
}

// Flag converts a 2-letter ISO 3166-1 alpha-2 country code into a regional
// indicator flag emoji, or "" when iso2 is not two ASCII letters.
func Flag(iso2 string) string {
	s := strings.ToUpper(strings.TrimSpace(iso2))
	if len(s) != 2 {
		return ""
	}
	a, b := s[0], s[1]
	if a < 'A' || a > 'Z' || b < 'A' || b > 'Z' {
		return ""
	}
	return string([]rune{0x1F1E6 + rune(a-'A'), 0x1F1E6 + rune(b-'A')})
}

var countryNamesRU = map[string]string{
	"AE": "ОАЭ",
	"AM": "Армения",
	"AR": "Аргентина",
	"AT": "Австрия",
	"AU": "Австралия",
	"AZ": "Азербайджан",
	"BD": "Бангладеш",
	"BE": "Бельгия",
	"BG": "Болгария",
	"BH": "Бахрейн",
	"BO": "Боливия",
	"BR": "Бразилия",
	"BY": "Беларусь",
	"CA": "Канада",
	"CH": "Швейцария",
	"CL": "Чили",
	"CN": "Китай",
	"CO": "Колумбия",
	"CR": "Коста-Рика",
	"CY": "Кипр",
	"CZ": "Чехия",
	"DE": "Германия",
	"DK": "Дания",
	"DO": "Доминикана",
	"EC": "Эквадор",
	"EE": "Эстония",
	"EG": "Египет",
	"ES": "Испания",
	"FI": "Финляндия",
	"FR": "Франция",
	"GB": "Великобритания",
	"GE": "Грузия",
	"GR": "Греция",
	"HK": "Гонконг",
	"HR": "Хорватия",
	"HU": "Венгрия",
	"ID": "Индонезия",
	"IE": "Ирландия",
	"IL": "Израиль",
	"IN": "Индия",
	"IS": "Исландия",
	"IT": "Италия",
	"JO": "Иордания",
	"JP": "Япония",
	"KE": "Кения",
	"KG": "Кыргызстан",
	"KH": "Камбоджа",
	"KR": "Южная Корея",
	"KW": "Кувейт",
	"KZ": "Казахстан",
	"LK": "Шри-Ланка",
	"LT": "Литва",
	"LU": "Люксембург",
	"LV": "Латвия",
	"MA": "Марокко",
	"MD": "Молдова",
	"ME": "Черногория",
	"MN": "Монголия",
	"MX": "Мексика",
	"MY": "Малайзия",
	"NG": "Нигерия",
	"NL": "Нидерланды",
	"NO": "Норвегия",
	"NZ": "Новая Зеландия",
	"OM": "Оман",
	"PA": "Панама",
	"PE": "Перу",
	"PH": "Филиппины",
	"PK": "Пакистан",
	"PL": "Польша",
	"PT": "Португалия",
	"PY": "Парагвай",
	"QA": "Катар",
	"RO": "Румыния",
	"RS": "Сербия",
	"RU": "Россия",
	"SA": "Саудовская Аравия",
	"SE": "Швеция",
	"SG": "Сингапур",
	"SI": "Словения",
	"SK": "Словакия",
	"TH": "Таиланд",
	"TJ": "Таджикистан",
	"TM": "Туркменистан",
	"TR": "Турция",
	"TW": "Тайвань",
	"UA": "Украина",
	"US": "США",
	"UY": "Уругвай",
	"UZ": "Узбекистан",
	"VN": "Вьетнам",
	"ZA": "ЮАР",
}

// CountryRU returns the Russian country name for iso2, falling back to
// uppercase iso2 when unknown.
func CountryRU(iso2 string) string {
	code := strings.ToUpper(strings.TrimSpace(iso2))
	if code == "" {
		return ""
	}
	if name, ok := countryNamesRU[code]; ok {
		return name
	}
	return code
}

type derpCity struct {
	cc   string
	city string
}

var derpLocations = map[string]derpCity{
	"nyc": {"US", "Нью-Йорк"},
	"sfo": {"US", "Сан-Франциско"},
	"sea": {"US", "Сиэтл"},
	"ord": {"US", "Чикаго"},
	"dfw": {"US", "Даллас"},
	"den": {"US", "Денвер"},
	"lax": {"US", "Лос-Анджелес"},
	"mia": {"US", "Майами"},
	"iad": {"US", "Ашберн"},
	"bos": {"US", "Бостон"},
	"hon": {"US", "Гонолулу"},
	"tor": {"CA", "Торонто"},
	"sao": {"BR", "Сан-Паулу"},
	"lhr": {"GB", "Лондон"},
	"lon": {"GB", "Лондон"},
	"fra": {"DE", "Франкфурт"},
	"ams": {"NL", "Амстердам"},
	"par": {"FR", "Париж"},
	"mad": {"ES", "Мадрид"},
	"waw": {"PL", "Варшава"},
	"vie": {"AT", "Вена"},
	"zur": {"CH", "Цюрих"},
	"hel": {"FI", "Хельсинки"},
	"sto": {"SE", "Стокгольм"},
	"dub": {"IE", "Дублин"},
	"sin": {"SG", "Сингапур"},
	"tok": {"JP", "Токио"},
	"nrt": {"JP", "Токио"},
	"hkg": {"HK", "Гонконг"},
	"syd": {"AU", "Сидней"},
	"blr": {"IN", "Бангалор"},
	"dxb": {"AE", "Дубай"},
	"jnb": {"ZA", "Йоханнесбург"},
	"nai": {"KE", "Найроби"},
	"scl": {"CL", "Сантьяго"},
	"bog": {"CO", "Богота"},
	"bue": {"AR", "Буэнос-Айрес"},
}

// DERPLocation maps a Tailscale DERP region code to a Russian city, country,
// and flag with Source "derp".
func DERPLocation(code string) (Info, bool) {
	c := strings.ToLower(strings.TrimSpace(code))
	d, ok := derpLocations[c]
	if !ok {
		return Info{}, false
	}
	return Info{
		CountryCode: d.cc,
		CountryName: CountryRU(d.cc),
		Flag:        Flag(d.cc),
		City:        d.city,
		Source:      "derp",
	}, true
}

type cacheEntry struct {
	info Info
	ok   bool
	at   time.Time
}

// Resolver performs non-blocking cached GeoIP lookups in the background and
// notifies via OnUpdate when new data arrives.
type Resolver struct {
	Client   *http.Client
	BaseURL  string
	Now      func() time.Time
	OnUpdate func()

	mu       sync.Mutex
	ctx      context.Context
	cancel   context.CancelFunc
	sem      chan struct{}
	wg       sync.WaitGroup
	inflight map[string]bool
	cache    map[string]cacheEntry
	closed   bool
}

// NewResolver returns an initialized Resolver with default settings.
func NewResolver() *Resolver {
	ctx, cancel := context.WithCancel(context.Background())
	return &Resolver{
		ctx:      ctx,
		cancel:   cancel,
		sem:      make(chan struct{}, maxConcurrency),
		inflight: make(map[string]bool),
		cache:    make(map[string]cacheEntry),
	}
}

func (r *Resolver) initLocked() {
	if r.ctx == nil {
		r.ctx, r.cancel = context.WithCancel(context.Background())
	}
	if r.sem == nil {
		r.sem = make(chan struct{}, maxConcurrency)
	}
	if r.inflight == nil {
		r.inflight = make(map[string]bool)
	}
	if r.cache == nil {
		r.cache = make(map[string]cacheEntry)
	}
}

func (r *Resolver) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

func (r *Resolver) baseURL() string {
	b := strings.TrimRight(strings.TrimSpace(r.BaseURL), "/")
	if b == "" {
		return defaultBaseURL
	}
	return b
}

func (r *Resolver) httpClient() *http.Client {
	if r.Client != nil {
		return r.Client
	}
	return http.DefaultClient
}

// Close cancels in-flight background lookups and waits for them to finish.
func (r *Resolver) Close() {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.initLocked()
	r.closed = true
	cancel := r.cancel
	r.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	r.wg.Wait()
}

// Lookup returns cached GeoIP info for public ip, or triggers an asynchronous
// background fetch on miss/expiry and returns (Info{}, false).
func (r *Resolver) Lookup(ip string) (Info, bool) {
	if r == nil {
		return Info{}, false
	}
	a, ok := parsePublicAddr(ip)
	if !ok {
		return Info{}, false
	}
	key := a.String()
	return r.lookupKey(key, key, r.baseURL()+"/"+key+"/json", peerCacheTTL)
}

// LookupSelf returns cached GeoIP info for the server's own public IP, or
// triggers an asynchronous background fetch on miss/expiry.
func (r *Resolver) LookupSelf() (Info, bool) {
	if r == nil {
		return Info{}, false
	}
	return r.lookupKey(selfCacheKey, "", r.baseURL()+"/json", selfCacheTTL)
}

// Snapshot returns a copy of cached self GeoIP info (if positive & cached) and
// a map of all positive peer GeoIP entries currently in cache.
func (r *Resolver) Snapshot() (self *Info, byIP map[string]Info) {
	if r == nil {
		return nil, nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.cache) == 0 {
		return nil, nil
	}
	byIP = make(map[string]Info, len(r.cache))
	for k, e := range r.cache {
		if !e.ok {
			continue
		}
		if k == selfCacheKey {
			cp := e.info
			self = &cp
			continue
		}
		byIP[k] = e.info
	}
	return self, byIP
}

func (r *Resolver) lookupKey(key, expectedIP, url string, positiveTTL time.Duration) (Info, bool) {
	now := r.now()

	r.mu.Lock()
	r.initLocked()
	if e, exists := r.cache[key]; exists {
		ttl := negBackoffTTL
		if e.ok {
			ttl = positiveTTL
		}
		if now.Sub(e.at) < ttl {
			r.mu.Unlock()
			return e.info, e.ok
		}
	}
	if r.closed || r.inflight[key] {
		r.mu.Unlock()
		return Info{}, false
	}
	r.inflight[key] = true
	r.wg.Add(1)
	ctx := r.ctx
	sem := r.sem
	r.mu.Unlock()

	go func() {
		defer r.wg.Done()
		defer func() {
			r.mu.Lock()
			delete(r.inflight, key)
			r.mu.Unlock()
		}()

		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			return
		}
		defer func() { <-sem }()

		info, ok := r.fetch(ctx, url, expectedIP)
		if ctx.Err() != nil {
			return
		}

		r.mu.Lock()
		if r.closed {
			r.mu.Unlock()
			return
		}
		if _, exists := r.cache[key]; !exists && len(r.cache) >= maxCacheSize {
			r.evictOldestLocked(r.now(), positiveTTL)
		}
		r.cache[key] = cacheEntry{info: info, ok: ok, at: r.now()}
		onUpdate := r.OnUpdate
		r.mu.Unlock()

		if ok && onUpdate != nil {
			onUpdate()
		}
	}()

	return Info{}, false
}

func (r *Resolver) evictOldestLocked(now time.Time, positiveTTL time.Duration) {
	for k, v := range r.cache {
		ttl := negBackoffTTL
		if v.ok {
			ttl = positiveTTL
		}
		if now.Sub(v.at) >= ttl {
			delete(r.cache, k)
		}
	}
	if len(r.cache) < maxCacheSize {
		return
	}
	var oldestKey string
	var oldestAt time.Time
	first := true
	for k, v := range r.cache {
		if first || v.at.Before(oldestAt) {
			oldestKey, oldestAt, first = k, v.at, false
		}
	}
	if !first {
		delete(r.cache, oldestKey)
	}
}

func (r *Resolver) fetch(parent context.Context, url, expectedIP string) (Info, bool) {
	ctx, cancel := context.WithTimeout(parent, fetchTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return Info{}, false
	}
	resp, err := r.httpClient().Do(req)
	if err != nil {
		return Info{}, false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return Info{}, false
	}
	var payload struct {
		IP      string `json:"ip"`
		City    string `json:"city"`
		Region  string `json:"region"`
		Country string `json:"country"`
		Org     string `json:"org"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxBodyBytes)).Decode(&payload); err != nil {
		return Info{}, false
	}
	cc := strings.ToUpper(strings.TrimSpace(payload.Country))
	if cc == "" {
		return Info{}, false
	}
	ip := strings.TrimSpace(payload.IP)
	if ip == "" {
		ip = expectedIP
	}
	return Info{
		IP:          ip,
		CountryCode: cc,
		CountryName: CountryRU(cc),
		Flag:        Flag(cc),
		City:        strings.TrimSpace(payload.City),
		Region:      strings.TrimSpace(payload.Region),
		Org:         strings.TrimSpace(payload.Org),
		Source:      "geoip",
	}, true
}
