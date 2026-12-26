package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"golang.org/x/net/idna"
)

const maxSubscriptionHosts = 500

type Profile struct {
	ID          string         `json:"id"`
	Name        string         `json:"name"`
	Protocol    string         `json:"protocol"`
	Transport   string         `json:"transport"`
	Auto        bool           `json:"auto,omitempty"`
	MemberCount int            `json:"memberCount,omitempty"`
	Members     []Profile      `json:"-"`
	Address     string         `json:"-"`
	Port        int            `json:"-"`
	Outbound    map[string]any `json:"-"`
	duplicateOf string
}

func newProfile(name string, out map[string]any) Profile {
	b, _ := json.Marshal(out)
	sum := sha256.Sum256(b)
	proto, _ := out["protocol"].(string)
	transport := "tcp"
	if stream, ok := out["streamSettings"].(map[string]any); ok {
		if v, ok := stream["network"].(string); ok {
			transport = v
		}
	}
	if name == "" {
		name = strings.ToUpper(proto)
	}
	address, port := endpointFromOutbound(out)
	return Profile{
		ID:        hex.EncodeToString(sum[:12]),
		Name:      name,
		Protocol:  proto,
		Transport: transport,
		Address:   address,
		Port:      port,
		Outbound:  out,
	}
}
func decodeBase64(s string) ([]byte, error) {
	s = strings.Join(strings.Fields(s), "")
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if b, e := enc.DecodeString(s); e == nil {
			return b, nil
		}
	}
	return nil, errors.New("Некорректный Base64")
}

type subscriptionMetadata struct {
	Title      string `json:"title,omitempty"`
	SupportURL string `json:"supportUrl,omitempty"`
	DNSDoH     string `json:"dnsDoh,omitempty"`
	// From subscription-userinfo: bytes used and allowed, expiry as Unix time.
	Upload   int64 `json:"upload,omitempty"`
	Download int64 `json:"download,omitempty"`
	Total    int64 `json:"total,omitempty"`
	Expire   int64 `json:"expire,omitempty"`
}

func cleanHeaderText(value string, maxLength int) string {
	value = strings.TrimSpace(strings.ToValidUTF8(value, ""))
	value = strings.Map(func(r rune) rune {
		if r < 32 || r == 127 {
			return -1
		}
		return r
	}, value)
	if len(value) > maxLength {
		value = value[:maxLength]
		for !utf8.ValidString(value) {
			value = value[:len(value)-1]
		}
	}
	return strings.TrimSpace(value)
}

func decodeProfileTitle(value string) string {
	value = cleanHeaderText(value, 1024)
	parts := strings.SplitN(value, ":", 2)
	if len(parts) != 2 {
		return cleanHeaderText(value, 120)
	}
	prefix, payload := strings.ToLower(strings.TrimSpace(parts[0])), strings.TrimSpace(parts[1])
	switch prefix {
	case "base64":
		if decoded, err := decodeBase64(payload); err == nil && utf8.Valid(decoded) {
			return cleanHeaderText(string(decoded), 120)
		}
	case "rwencodebase64":
		if decoded, err := decodeBase64(payload); err == nil && utf8.Valid(decoded) {
			return cleanHeaderText(string(decoded), 120)
		}
		return cleanHeaderText(payload, 120)
	case "urlencoded", "urlencode":
		if decoded, err := url.QueryUnescape(payload); err == nil {
			return cleanHeaderText(decoded, 120)
		}
	}
	return cleanHeaderText(value, 120)
}

func normalizedHTTPSURL(value string, defaultPath string, allowQuery bool) string {
	value = strings.TrimSpace(strings.ToValidUTF8(value, ""))
	if len(value) > 2048 {
		return ""
	}
	value = cleanHeaderText(value, 2048)
	if value == "" {
		return ""
	}
	if !strings.Contains(value, "://") {
		value = "https://" + value
	}
	parsed, err := url.Parse(value)
	if err != nil || parsed.Scheme != "https" || parsed.Hostname() == "" || parsed.User != nil || parsed.Fragment != "" {
		return ""
	}
	if defaultPath != "" && (parsed.Path == "" || parsed.Path == "/") {
		parsed.Path = defaultPath
	}
	if !allowQuery && parsed.RawQuery != "" {
		return ""
	}
	return parsed.String()
}

func subscriptionMetadataFromHeaders(header http.Header) subscriptionMetadata {
	metadata := subscriptionMetadata{
		Title:      decodeProfileTitle(header.Get("profile-title")),
		SupportURL: normalizedHTTPSURL(header.Get("support-url"), "", true),
		DNSDoH:     normalizedHTTPSURL(header.Get("dns-doh"), "/dns-query", false),
	}
	// subscription-userinfo: upload=…; download=…; total=…; expire=… (Remnawave,
	// Marzban, 3x-ui). total=0 means no limit, expire=0 means no end date.
	for _, part := range strings.Split(header.Get("subscription-userinfo"), ";") {
		key, raw, found := strings.Cut(strings.TrimSpace(part), "=")
		if !found {
			continue
		}
		value, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
		if err != nil || value < 0 {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(key)) {
		case "upload":
			metadata.Upload = value
		case "download":
			metadata.Download = value
		case "total":
			metadata.Total = value
		case "expire":
			metadata.Expire = value
		}
	}
	return metadata
}

type subscriptionLogf func(format string, values ...any)

func subscriptionHost(address string) string {
	if parsed, err := url.Parse(address); err == nil && parsed.Hostname() != "" {
		return parsed.Hostname()
	}
	return "invalid"
}

func validSubscriptionURL(address string) bool {
	u, e := url.Parse(address)
	return e == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil
}

// downloadSubscription retries once: right after login, resume or a TUN
// teardown Windows often needs a moment before DNS and routes settle.
func downloadSubscription(ctx context.Context, address string, logf subscriptionLogf) ([]byte, subscriptionMetadata, error) {
	var lastErr error
	for attempt := 1; attempt <= 2; attempt++ {
		body, metadata, retry, err := downloadSubscriptionOnce(ctx, address, logf)
		if err == nil {
			return body, metadata, nil
		}
		lastErr = err
		if !retry || attempt == 2 {
			break
		}
		select {
		case <-ctx.Done():
			return nil, subscriptionMetadata{}, lastErr
		case <-time.After(1500 * time.Millisecond):
		}
	}
	return nil, subscriptionMetadata{}, lastErr
}

func downloadSubscriptionOnce(ctx context.Context, address string, logf subscriptionLogf) ([]byte, subscriptionMetadata, bool, error) {
	if !validSubscriptionURL(address) {
		return nil, subscriptionMetadata{}, false, errors.New("Нужна HTTPS-ссылка на подписку")
	}
	client := &http.Client{Timeout: 20 * time.Second, CheckRedirect: func(r *http.Request, via []*http.Request) error {
		if len(via) >= 5 || r.URL.Scheme != "https" || r.URL.User != nil {
			return errors.New("Недопустимое перенаправление")
		}
		return nil
	}}
	defer client.CloseIdleConnections()
	req, e := http.NewRequestWithContext(ctx, "GET", address, nil)
	if e != nil {
		return nil, subscriptionMetadata{}, false, errors.New("Некорректная ссылка")
	}
	setClientIdentityHeaders(req, currentDeviceInfo())
	req.Header.Set("Accept", "application/json, text/plain;q=0.9")
	host := subscriptionHost(address)
	resp, e := client.Do(req)
	if e != nil {
		cause, message := subscriptionFetchReason(e)
		if logf != nil {
			logf("subscription download failed host=%s cause=%s", host, cause)
		}
		return nil, subscriptionMetadata{}, !strings.HasPrefix(cause, "tls:"), errors.New(message)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		if logf != nil {
			logf("subscription download failed host=%s status=%d", host, resp.StatusCode)
		}
		return nil, subscriptionMetadata{}, resp.StatusCode >= 500, fmt.Errorf("Сервер подписки вернул HTTP %d", resp.StatusCode)
	}
	metadata := subscriptionMetadataFromHeaders(resp.Header)
	b, e := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024+1))
	if e != nil {
		if logf != nil {
			cause, _ := subscriptionFetchReason(e)
			logf("subscription read failed host=%s cause=%s", host, cause)
		}
		return nil, metadata, true, errors.New("Ошибка чтения подписки")
	}
	if len(b) > 4*1024*1024 {
		return nil, metadata, false, errors.New("Подписка превышает 4 МБ")
	}
	return b, metadata, false, nil
}

// fetchSubscription loads one source. With preferCache the saved copy is used
// without touching the network; otherwise the network wins and the saved copy
// is only a fallback when the download fails.
func fetchSubscription(ctx context.Context, address string, preferCache bool, logf subscriptionLogf) ([]Profile, int, subscriptionMetadata, bool, error) {
	if !validSubscriptionURL(address) {
		return nil, 0, subscriptionMetadata{}, false, errors.New("Нужна HTTPS-ссылка на подписку")
	}
	host := subscriptionHost(address)
	fromCache := func() ([]Profile, int, subscriptionMetadata, bool, error) {
		cached, err := loadSubscriptionCache(address)
		if err != nil {
			return nil, 0, subscriptionMetadata{}, false, err
		}
		skipped := 0
		profiles, err := parseSubscriptionWithStats(cached.Body, &skipped)
		if err != nil {
			return nil, 0, subscriptionMetadata{}, false, err
		}
		if logf != nil {
			logf("subscription loaded from cache host=%s saved_at=%s profiles=%d", host, time.Unix(cached.SavedAt, 0).UTC().Format(time.RFC3339), len(profiles))
		}
		return profiles, skipped, cached.Metadata, true, nil
	}
	if preferCache {
		if profiles, skipped, metadata, cached, err := fromCache(); err == nil {
			return profiles, skipped, metadata, cached, nil
		}
	}
	body, metadata, err := downloadSubscription(ctx, address, logf)
	if err == nil {
		skipped := 0
		var profiles []Profile
		profiles, err = parseSubscriptionWithStats(body, &skipped)
		if err == nil {
			if saveErr := saveSubscriptionCache(address, body, metadata); saveErr != nil && logf != nil {
				logf("subscription cache write failed host=%s: %v", host, saveErr)
			}
			return profiles, skipped, metadata, false, nil
		}
	}
	if profiles, skipped, cachedMetadata, cached, cacheErr := fromCache(); cacheErr == nil {
		if logf != nil {
			logf("subscription refresh failed, using saved copy host=%s error=%q", host, err.Error())
		}
		return profiles, skipped, cachedMetadata, cached, nil
	}
	return nil, 0, metadata, false, err
}

type subscriptionSourceStatus struct {
	Index    int                  `json:"index"`
	Profiles int                  `json:"profiles"`
	Skipped  int                  `json:"skipped"`
	Metadata subscriptionMetadata `json:"metadata"`
	Cached   bool                 `json:"cached,omitempty"`
	Error    string               `json:"error,omitempty"`
}

type subscriptionFetchResult struct {
	index    int
	profiles []Profile
	skipped  int
	metadata subscriptionMetadata
	cached   bool
	err      error
}

// Preserve the original ID for the first occurrence (existing favorites).
// Copies need distinct, repeatable IDs for selection, ping and favorites.
type profileOccurrences map[string]int

func (seen profileOccurrences) assign(profiles []Profile) {
	for i := range profiles {
		profile := &profiles[i]
		key := profile.connectionID()
		if n := seen[key]; n > 0 {
			profile.duplicateOf = key
			sum := sha256.Sum256([]byte(fmt.Sprintf("copy:%s:%d", key, n)))
			profile.ID = hex.EncodeToString(sum[:12])
		}
		seen[key]++
	}
}

func (p Profile) connectionID() string {
	if p.duplicateOf != "" {
		return p.duplicateOf
	}
	return p.ID
}

func uniqueProfiles(profiles []Profile) []Profile {
	seen := make(map[string]bool)
	var unique []Profile
	for _, p := range profiles {
		if key := p.connectionID(); !seen[key] {
			unique = append(unique, p)
			seen[key] = true
		}
	}
	return unique
}

func fetchSubscriptions(ctx context.Context, addresses []string, excludeDuplicates []bool, preferCache bool, logf subscriptionLogf) ([]Profile, []subscriptionSourceStatus, int, error) {
	results := make([]subscriptionFetchResult, len(addresses))
	var wait sync.WaitGroup
	for index, address := range addresses {
		wait.Add(1)
		go func() {
			defer wait.Done()
			profiles, skipped, metadata, cached, err := fetchSubscription(ctx, address, preferCache, logf)
			results[index] = subscriptionFetchResult{index: index, profiles: profiles, skipped: skipped, metadata: metadata, cached: cached, err: err}
		}()
	}
	wait.Wait()

	var merged []Profile
	seen := make(profileOccurrences)
	statuses := make([]subscriptionSourceStatus, 0, len(results))
	totalSkipped := 0
	successful := 0
	firstError := ""
	for _, result := range results {
		// Count even hidden copies so changing one subscription's filter
		// never reassigns the favorites of a later source.
		seen.assign(result.profiles)
		if result.index < len(excludeDuplicates) && excludeDuplicates[result.index] {
			result.profiles = uniqueProfiles(result.profiles)
		}
		status := subscriptionSourceStatus{Index: result.index, Profiles: len(result.profiles), Skipped: result.skipped, Metadata: result.metadata, Cached: result.cached}
		if result.err != nil {
			status.Error = result.err.Error()
			if firstError == "" {
				firstError = status.Error
			}
		} else {
			successful++
			merged = append(merged, result.profiles...)
			totalSkipped += result.skipped
		}
		statuses = append(statuses, status)
	}
	if successful == 0 {
		if firstError == "" {
			firstError = "Список подписок пуст"
		}
		return nil, statuses, 0, errors.New(firstError)
	}
	return merged, statuses, totalSkipped, nil
}
func parseSubscription(b []byte) ([]Profile, error) {
	return parseSubscriptionWithStats(b, nil)
}

func parseSubscriptionWithStats(b []byte, skippedUnsupported *int) ([]Profile, error) {
	s := strings.TrimSpace(strings.TrimPrefix(string(b), "\ufeff"))
	if !strings.HasPrefix(s, "[") && !strings.HasPrefix(s, "{") && !strings.Contains(s, "://") {
		decoded, err := decodeBase64(s)
		if err != nil {
			return nil, errors.New("Формат подписки не распознан")
		}
		s = strings.TrimSpace(strings.TrimPrefix(string(decoded), "\ufeff"))
	}
	var profiles []Profile
	endpoints := 0
	add := func(p Profile) {
		endpoints += max(1, p.MemberCount)
		profiles = append(profiles, p)
	}
	skip := func() {
		if skippedUnsupported != nil {
			(*skippedUnsupported)++
		}
	}
	addLink := func(link string) {
		if endpoints > maxSubscriptionHosts {
			return
		}
		profile, err := parseURI(link)
		if err != nil {
			skip()
			return
		}
		if ip := net.ParseIP(strings.TrimSpace(profile.Address)); ip == nil || !ip.IsUnspecified() {
			add(profile)
		}
	}
	if strings.HasPrefix(s, "[") || strings.HasPrefix(s, "{") {
		var data any
		if json.Unmarshal([]byte(s), &data) != nil {
			return nil, errors.New("Некорректный JSON")
		}
		items, array := data.([]any)
		if !array {
			items = []any{data}
		}
		for _, raw := range items {
			if endpoints > maxSubscriptionHosts {
				break
			}
			if link, ok := raw.(string); ok {
				addLink(strings.TrimSpace(link))
				continue
			}
			item, _ := raw.(map[string]any)
			for _, p := range profilesFromXrayJSON(item, skip) {
				add(p)
			}
		}
	} else {
		// Split at link boundaries, preserving spaces in unescaped display names.
		for _, line := range strings.Split(strings.ReplaceAll(s, "\r", "\n"), "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			start := 0
			for _, match := range subscriptionLinkBoundary.FindAllStringSubmatchIndex(line, -1) {
				addLink(line[start:match[0]])
				start = match[2]
			}
			addLink(line[start:])
		}
	}
	if len(profiles) == 0 {
		return nil, errors.New("Нет поддерживаемых серверов. Нужны Xray JSON или ссылки VLESS, VMess, Trojan, Shadowsocks, Hysteria2")
	}
	if endpoints > maxSubscriptionHosts {
		return nil, errors.New("В подписке больше 500 серверов")
	}
	make(profileOccurrences).assign(profiles)
	return profiles, nil
}

var subscriptionLinkBoundary = regexp.MustCompile("[ \\t]+([A-Za-z][A-Za-z0-9+.-]*://)")
var xrayJSONProtocols = map[string]bool{"vless": true, "vmess": true, "trojan": true, "shadowsocks": true, "hysteria": true}

// A single Xray config can hold a whole pool of independent proxies.
func profilesFromXrayJSON(item map[string]any, skip func()) []Profile {
	name, _ := item["remarks"].(string)
	outs, _ := item["outbounds"].([]any)
	if _, ok := item["protocol"]; ok {
		outs = []any{item}
	}
	var profiles []Profile
	var tags []string
	attempted := false
	for _, raw := range outs {
		out, _ := raw.(map[string]any)
		proto, _ := out["protocol"].(string)
		if !xrayJSONProtocols[proto] {
			continue
		}
		attempted = true
		clean := sanitizedOutbound(out)
		tag, _ := out["tag"].(string)
		label := name
		if label == "" {
			label = tag
		} else if tag != "" && tag != "proxy" && len(outs) > 1 {
			label += " · " + tag
		}
		for _, single := range splitOutboundServers(clean) {
			address, port := endpointFromOutbound(single)
			if strings.TrimSpace(address) == "" || port < 1 || port > 65535 {
				skip()
				continue
			}
			if ip := net.ParseIP(strings.TrimSpace(address)); ip != nil && ip.IsUnspecified() {
				continue
			}
			profiles = append(profiles, newProfile(label, single))
			tags = append(tags, tag)
			if len(profiles) > maxSubscriptionHosts {
				return profiles
			}
		}
	}
	if !attempted {
		skip()
	}
	routing, _ := item["routing"].(map[string]any)
	balancers, _ := routing["balancers"].([]any)
	return groupXrayOutbounds(name, profiles, tags, balancers, skip)
}

// Xray requires one endpoint per outbound, including in legacy arrays.
func splitOutboundServers(out map[string]any) []map[string]any {
	settings, _ := out["settings"].(map[string]any)
	key := "servers"
	if out["protocol"] == "vless" || out["protocol"] == "vmess" {
		key = "vnext"
	}
	servers, _ := settings[key].([]any)
	if len(servers) < 2 || settings["address"] != nil {
		return []map[string]any{out}
	}
	var result []map[string]any
	for _, server := range servers {
		single := maps.Clone(out)
		config := maps.Clone(settings)
		config[key] = []any{server}
		single["settings"] = config
		result = append(result, single)
	}
	return result
}

// sanitizedOutbound imports connection settings only. Subscription-supplied
// listeners, routing, proxy chaining, reverse tunnels, sockopt (interface,
// mark, dialerProxy) and TCP masks are dropped; the client owns those. UDP
// masks (Hysteria2 salamander obfs) and QUIC parameters are kept because the
// server requires them.
func sanitizedOutbound(out map[string]any) map[string]any {
	proto, _ := out["protocol"].(string)
	settings, _ := cloneObject(map[string]any{"settings": out["settings"]})
	cleanSettings, _ := settings["settings"].(map[string]any)
	if cleanSettings != nil {
		delete(cleanSettings, "reverse")
	}
	clean := map[string]any{"protocol": proto, "settings": cleanSettings, "tag": "proxy"}
	if st, ok := out["streamSettings"].(map[string]any); ok {
		copy := map[string]any{}
		for k, v := range st {
			switch k {
			case "sockopt":
			case "finalmask":
				if mask := sanitizedFinalMask(v); mask != nil {
					copy[k] = mask
				}
			default:
				copy[k] = v
			}
		}
		clean["streamSettings"] = copy
	}
	return clean
}

func sanitizedFinalMask(value any) map[string]any {
	mask, _ := value.(map[string]any)
	if mask == nil {
		return nil
	}
	result := map[string]any{}
	if udp, ok := mask["udp"].([]any); ok && len(udp) > 0 {
		result["udp"] = udp
	}
	if quic, ok := mask["quicParams"].(map[string]any); ok {
		result["quicParams"] = quic
	}
	if len(result) == 0 {
		return nil
	}
	return result
}

func parseURI(raw string) (Profile, error) {
	if strings.HasPrefix(strings.ToLower(raw), "vmess://") {
		return parseVMessLink(raw[len("vmess://"):])
	}
	u, e := url.Parse(raw)
	if e != nil || u.User == nil || u.Hostname() == "" {
		return Profile{}, errors.New("Некорректная ссылка сервера")
	}
	if u.Scheme != "ss" && u.Scheme != "vless" && u.Scheme != "trojan" && u.Scheme != "hysteria2" && u.Scheme != "hy2" {
		return Profile{}, fmt.Errorf("URI-протокол %s пока не поддерживается; используйте Xray JSON", u.Scheme)
	}
	port, e := strconv.Atoi(u.Port())
	if e != nil || port < 1 || port > 65535 {
		return Profile{}, errors.New("Некорректный порт сервера")
	}
	q := u.Query()
	if u.Scheme == "ss" {
		return parseShadowsocksLink(u, port)
	}
	if u.Scheme == "hysteria2" || u.Scheme == "hy2" {
		obfs := strings.ToLower(strings.TrimSpace(q.Get("obfs")))
		obfsPassword := q.Get("obfs-password")
		if obfs != "" && obfs != "none" && obfs != "salamander" {
			return Profile{}, fmt.Errorf("Hysteria2 obfs %s не поддерживается; доступен salamander", obfs)
		}
		if obfs == "salamander" && obfsPassword == "" {
			return Profile{}, errors.New("Для Hysteria2 obfs salamander нужен obfs-password")
		}
		password := u.User.Username()
		if suffix, exists := u.User.Password(); exists {
			password += ":" + suffix
		}
		if password == "" {
			return Profile{}, errors.New("Hysteria2 требует пароль")
		}
		serverName := q.Get("sni")
		if serverName == "" {
			serverName = u.Hostname()
		}
		alpn := []string{"h3"}
		if q.Get("alpn") != "" {
			alpn = strings.Split(q.Get("alpn"), ",")
		}
		certificatePin := strings.TrimSpace(q.Get("pinSHA256"))
		if certificatePin == "" {
			certificatePin = strings.TrimSpace(q.Get("pcs"))
		}
		insecure := q.Get("insecure") == "1" || strings.EqualFold(q.Get("insecure"), "true")
		if insecure && certificatePin == "" {
			return Profile{}, errors.New("Hysteria2 insecure=1 больше не поддерживается Xray; добавьте pinSHA256 сертификата")
		}
		tlsSettings := map[string]any{"serverName": serverName, "alpn": alpn}
		if certificatePin != "" {
			tlsSettings["pinnedPeerCertSha256"] = certificatePin
		}
		if verifyName := strings.TrimSpace(q.Get("vcn")); verifyName != "" {
			tlsSettings["verifyPeerCertByName"] = verifyName
		}
		stream := map[string]any{
			"network":          "hysteria",
			"security":         "tls",
			"tlsSettings":      tlsSettings,
			"hysteriaSettings": map[string]any{"version": 2, "auth": password},
		}
		if obfs == "salamander" {
			stream["finalmask"] = map[string]any{"udp": []any{map[string]any{
				"type":     "salamander",
				"settings": map[string]any{"password": obfsPassword},
			}}}
		}
		out := map[string]any{
			"tag":            "proxy",
			"protocol":       "hysteria",
			"settings":       map[string]any{"version": 2, "address": u.Hostname(), "port": port},
			"streamSettings": stream,
		}
		return newProfile(u.Fragment, out), nil
	}
	security := q.Get("security")
	if security == "" {
		if u.Scheme == "trojan" {
			security = "tls"
		} else {
			security = "none"
		}
	}
	stream, err := linkStream(q, security)
	if err != nil {
		return Profile{}, err
	}
	out := map[string]any{"tag": "proxy", "protocol": u.Scheme, "streamSettings": stream}
	if u.Scheme == "vless" {
		encryption := q.Get("encryption")
		if encryption == "" {
			encryption = "none"
		}
		out["settings"] = map[string]any{"vnext": []any{map[string]any{"address": u.Hostname(), "port": port, "users": []any{map[string]any{"id": u.User.Username(), "encryption": encryption, "flow": q.Get("flow")}}}}}
	} else {
		out["settings"] = map[string]any{"servers": []any{map[string]any{"address": u.Hostname(), "port": port, "password": u.User.Username()}}}
	}
	return newProfile(u.Fragment, out), nil
}

func linkStream(q url.Values, security string) (map[string]any, error) {
	stream := map[string]any{}
	network := q.Get("type")
	if network == "" {
		network = "tcp"
	}
	stream["network"] = network
	stream["security"] = security
	switch security {
	case "tls":
		tls := map[string]any{"serverName": q.Get("sni"), "fingerprint": q.Get("fp")}
		if q.Get("alpn") != "" {
			tls["alpn"] = strings.Split(q.Get("alpn"), ",")
		}
		stream["tlsSettings"] = tls
	case "reality":
		stream["realitySettings"] = map[string]any{"serverName": q.Get("sni"), "fingerprint": q.Get("fp"), "publicKey": q.Get("pbk"), "shortId": q.Get("sid"), "spiderX": q.Get("spx")}
	case "none":
	default:
		return nil, errors.New("Неизвестный тип защиты соединения")
	}
	switch network {
	case "tcp", "raw":
		if h := q.Get("headerType"); h != "" && h != "none" {
			return nil, errors.New("TCP headerType требует Xray JSON")
		}
	case "ws":
		stream["wsSettings"] = map[string]any{"path": q.Get("path"), "headers": map[string]string{"Host": q.Get("host")}}
	case "grpc":
		stream["grpcSettings"] = map[string]any{"serviceName": q.Get("serviceName"), "authority": q.Get("authority"), "multiMode": q.Get("mode") == "multi"}
	case "xhttp":
		x := map[string]any{"path": q.Get("path"), "host": q.Get("host")}
		if q.Get("mode") != "" {
			x["mode"] = q.Get("mode")
		}
		if q.Get("extra") != "" {
			var extra map[string]any
			if json.Unmarshal([]byte(q.Get("extra")), &extra) != nil {
				return nil, errors.New("Некорректный XHTTP extra")
			}
			x["extra"] = extra
		}
		stream["xhttpSettings"] = x
	case "httpupgrade":
		stream["httpupgradeSettings"] = map[string]any{"path": q.Get("path"), "host": q.Get("host")}
	default:
		return nil, fmt.Errorf("Транспорт %s требует Xray JSON", network)
	}
	return stream, nil
}

func makeConfig(p Profile) ([]byte, error) {
	return makeConfigWithDNS(p, "cloudflare", nil)
}

func makeConfigWithDNS(p Profile, dnsID string, customServers []string) ([]byte, error) {
	return makeConfigWithOptions(p, dnsID, customServers, false, "auto")
}

func makeConfigWithOptions(p Profile, dnsID string, customServers []string, fragmentation bool, outboundInterface string) ([]byte, error) {
	return makeConfigWithRoutingOptions(p, dnsID, customServers, fragmentation, outboundInterface, routingOptions{})
}

type routingOptions struct {
	UseBackupProbe  bool
	BalanceStrategy string
	Network         networkOptions
	Managed         bool
	Mode            string
	DirectDomains   []string
	IPRules         []string
	// Processes are executable names (without .exe) matched by Xray's
	// process rule; written as app:steam.exe in the rule list.
	Processes []string
	// Proxy is the system-proxy mode: local SOCKS/HTTP inbounds instead of TUN.
	Proxy        bool
	GeoIPURL     string
	GeoSiteURL   string
	AssetDir     string
	NeedsGeoIP   bool
	NeedsGeoSite bool
}

func validGeoDataTag(value string) bool {
	if value == "" || len(value) > 128 {
		return false
	}
	for _, character := range value {
		if (character >= 'a' && character <= 'z') || (character >= 'A' && character <= 'Z') ||
			(character >= '0' && character <= '9') || strings.ContainsRune("-_.@", character) {
			continue
		}
		return false
	}
	return true
}

// splitRoutingRules accepts one rule per line; other lines may also hold
// several rules separated by commas or spaces. A regexp keeps its whole line
// because commas are part of the syntax ({2,3}).
func splitRoutingRules(lines []string) []string {
	var rules []string
	for _, raw := range lines {
		for _, line := range strings.Split(strings.ReplaceAll(raw, "\r", "\n"), "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			lower := strings.ToLower(line)
			if strings.HasPrefix(lower, "regexp:") {
				rules = append(rules, line)
				continue
			}
			// Program paths may contain spaces, so app: lines split on commas only.
			if strings.HasPrefix(lower, "app:") {
				for _, part := range strings.Split(line, ",") {
					if part = strings.TrimSpace(part); part != "" {
						if !strings.HasPrefix(strings.ToLower(part), "app:") {
							part = "app:" + part
						}
						rules = append(rules, part)
					}
				}
				continue
			}
			rules = append(rules, strings.Fields(strings.ReplaceAll(line, ",", " "))...)
		}
	}
	return rules
}

// Xray matches sniffed and resolved names in their ASCII (punycode) form, so
// Cyrillic rules such as "домен.рф" must be stored as "xn--d1acufc.xn--p1ai".
func asciiRoutingDomain(value string) (string, error) {
	value = strings.ToLower(value)
	if isASCII(value) {
		return value, nil
	}
	converted, err := idna.Lookup.ToASCII(value)
	if err != nil {
		converted, err = idna.Punycode.ToASCII(value)
	}
	if err != nil {
		return "", errors.New("Правило маршрутизации содержит недопустимый домен")
	}
	return converted, nil
}

// asciiRoutingRegexp converts every run of non-ASCII letters (a whole label
// such as "рф" in ".*\.рф$") to punycode and checks that the result compiles
// with the same RE2 engine Xray uses.
func asciiRoutingRegexp(value string) (string, error) {
	if !isASCII(value) {
		var builder strings.Builder
		runes := []rune(value)
		for index := 0; index < len(runes); {
			if runes[index] < 128 {
				builder.WriteRune(runes[index])
				index++
				continue
			}
			end := index
			for end < len(runes) && (runes[end] >= 128 || runes[end] == '-' || (runes[end] >= '0' && runes[end] <= '9')) {
				end++
			}
			label, err := idna.Punycode.ToASCII(strings.ToLower(string(runes[index:end])))
			if err != nil {
				return "", errors.New("Правило regexp: содержит недопустимые символы")
			}
			builder.WriteString(regexp.QuoteMeta(label))
			index = end
		}
		value = builder.String()
	}
	if _, err := regexp.Compile(value); err != nil {
		return "", errors.New("Правило regexp: содержит некорректное регулярное выражение")
	}
	return value, nil
}

func isASCII(value string) bool {
	for index := 0; index < len(value); index++ {
		if value[index] >= 128 {
			return false
		}
	}
	return true
}

func newRoutingOptions(mode string, directDomains []string, geoIPURL, geoSiteURL string) (routingOptions, error) {
	if mode == "" {
		mode = "full"
	}
	if mode != "full" && mode != "bypass" && mode != "proxy_only" {
		return routingOptions{}, errors.New("Неизвестный режим маршрутизации")
	}
	if mode == "full" {
		// Keep the saved rules and sources in the UI, but do not activate them.
		return routingOptions{Mode: mode}, nil
	}
	normalized := make([]string, 0, len(directDomains))
	ipRules := make([]string, 0, len(directDomains))
	seen := make(map[string]struct{}, len(directDomains))
	needsGeoIP := false
	needsGeoSite := false
	var processes []string
	for _, item := range splitRoutingRules(directDomains) {
		if len(item) > 255 || strings.ContainsAny(item, "\"'") {
			return routingOptions{}, errors.New("Правило маршрутизации содержит недопустимый домен")
		}
		if lower := strings.ToLower(item); strings.Contains(item, "\\") && !strings.HasPrefix(lower, "regexp:") && !strings.HasPrefix(lower, "app:") {
			return routingOptions{}, errors.New("Обратная косая черта допустима только в правилах regexp: и app:")
		}
		lowerItem := strings.ToLower(item)
		if strings.HasPrefix(lowerItem, "app:") {
			names, appErr := processRuleNames(item[len("app:"):])
			if appErr != nil {
				return routingOptions{}, appErr
			}
			for _, name := range names {
				if _, exists := seen["app:"+name]; !exists {
					seen["app:"+name] = struct{}{}
					processes = append(processes, name)
				}
			}
			if len(normalized)+len(ipRules)+len(processes) > 512 {
				return routingOptions{}, errors.New("Можно добавить не больше 512 правил маршрутизации")
			}
			continue
		}
		ipRule := ""
		if ip := net.ParseIP(item); ip != nil {
			ipRule = ip.String()
		} else if _, network, err := net.ParseCIDR(item); err == nil {
			ipRule = network.String()
		} else if strings.HasPrefix(lowerItem, "geoip:") {
			value := strings.TrimSpace(lowerItem[len("geoip:"):])
			if !validGeoDataTag(value) {
				return routingOptions{}, errors.New("Правило geoip: содержит недопустимое имя списка")
			}
			ipRule = "geoip:" + value
			needsGeoIP = true
		}
		if ipRule != "" {
			if _, exists := seen[ipRule]; !exists {
				seen[ipRule] = struct{}{}
				ipRules = append(ipRules, ipRule)
			}
			if len(normalized)+len(ipRules)+len(processes) > 512 {
				return routingOptions{}, errors.New("Можно добавить не больше 512 правил маршрутизации")
			}
			continue
		}
		prefix := "domain:"
		value := item
		for _, candidate := range []string{"domain:", "full:", "keyword:", "regexp:", "geosite:"} {
			if strings.HasPrefix(strings.ToLower(value), candidate) {
				prefix = candidate
				value = value[len(candidate):]
				break
			}
		}
		value = strings.TrimSpace(value)
		if value == "" || strings.ContainsAny(value, " \t\r\n") {
			return routingOptions{}, errors.New("Правило маршрутизации содержит пустой или недопустимый домен")
		}
		if prefix == "geosite:" {
			if !validGeoDataTag(value) {
				return routingOptions{}, errors.New("Правило geosite: содержит недопустимое имя списка")
			}
			value = strings.ToLower(value)
			needsGeoSite = true
		} else if prefix == "regexp:" {
			var ruleErr error
			if value, ruleErr = asciiRoutingRegexp(value); ruleErr != nil {
				return routingOptions{}, ruleErr
			}
		} else {
			var ruleErr error
			if value, ruleErr = asciiRoutingDomain(value); ruleErr != nil {
				return routingOptions{}, ruleErr
			}
			if prefix == "domain:" {
				value = strings.TrimSuffix(value, ".")
				if strings.Contains(value, "/") || strings.Contains(value, ":") || !strings.Contains(value, ".") {
					return routingOptions{}, errors.New("Укажите домен вроде example.com или используйте full:/keyword:")
				}
			}
		}
		normalizedItem := prefix + value
		if _, exists := seen[normalizedItem]; exists {
			continue
		}
		seen[normalizedItem] = struct{}{}
		normalized = append(normalized, normalizedItem)
		if len(normalized)+len(ipRules)+len(processes) > 512 {
			return routingOptions{}, errors.New("Можно добавить не больше 512 правил маршрутизации")
		}
	}
	if len(normalized)+len(ipRules)+len(processes) == 0 {
		return routingOptions{}, errors.New("Для выбранного режима укажите хотя бы одно правило")
	}
	geoIPURL, err := normalizeGeoDataURL(geoIPURL, "GeoIP")
	if err != nil {
		return routingOptions{}, err
	}
	geoSiteURL, err = normalizeGeoDataURL(geoSiteURL, "GeoSite")
	if err != nil {
		return routingOptions{}, err
	}
	if needsGeoIP && geoIPURL == "" {
		return routingOptions{}, errors.New("Для правил geoip: укажите HTTPS-ссылку на geoip.dat")
	}
	if needsGeoSite && geoSiteURL == "" {
		return routingOptions{}, errors.New("Для правил geosite: укажите HTTPS-ссылку на geosite.dat")
	}
	return routingOptions{
		Mode:          mode,
		DirectDomains: normalized,
		IPRules:       ipRules,
		Processes:     processes,
		GeoIPURL:      geoIPURL,
		GeoSiteURL:    geoSiteURL,
		NeedsGeoIP:    needsGeoIP,
		NeedsGeoSite:  needsGeoSite,
	}, nil
}

// processRuleNames turns "steam.exe" into the names Xray compares: the file
// name without .exe, as typed and in lower case (Windows names keep their case).
func processRuleNames(raw string) ([]string, error) {
	name := strings.TrimSpace(raw)
	if index := strings.LastIndexAny(name, "\\/"); index >= 0 {
		name = name[index+1:]
	}
	if len(name) >= 4 && strings.EqualFold(name[len(name)-4:], ".exe") {
		name = name[:len(name)-4]
	}
	if name == "" || len(name) > 128 || strings.ContainsAny(name, "<>:\"|?*") {
		return nil, errors.New("Правило app: должно содержать имя программы, например app:steam.exe")
	}
	names := []string{name}
	if lower := strings.ToLower(name); lower != name {
		names = append(names, lower)
	}
	return names, nil
}

// inboundTags are the local entry points whose traffic the routing rules see.
func (routing routingOptions) inboundTags() []string {
	if routing.Proxy {
		return []string{"socks-in", "http-in"}
	}
	return []string{"tun-in"}
}

func (routing routingOptions) hasSelectionRules() bool {
	return len(routing.DirectDomains) > 0 || len(routing.IPRules) > 0 || len(routing.Processes) > 0
}

// A catch-all rule prevents IPIfNonMatch from ever retrying with DNS.
func (routing routingOptions) domainStrategy() string {
	if len(routing.IPRules) > 0 || routing.Network.LAN {
		return "IPOnDemand"
	}
	return "AsIs"
}

func routingSelectionRules(r routingOptions, key, target string) []any {
	var rules []any
	add := func(field, label string, items []string) {
		rules = append(rules, map[string]any{"type": "field", "inboundTag": r.inboundTags(), field: items, key: target, "ruleTag": label})
	}
	if len(r.Processes) > 0 {
		add("process", "Приложения", r.Processes)
	}
	for _, item := range r.DirectDomains {
		add("domain", item, []string{item})
	}
	for _, item := range r.IPRules {
		add("ip", item, []string{item})
	}
	return rules
}

func attachGeoDataConfig(config map[string]any, routing routingOptions) {
	if routing.AssetDir == "" {
		return
	}
	assets := make([]any, 0, 2)
	if routing.NeedsGeoIP {
		assets = append(assets, map[string]any{"url": routing.GeoIPURL, "file": "geoip.dat"})
	}
	if routing.NeedsGeoSite {
		assets = append(assets, map[string]any{"url": routing.GeoSiteURL, "file": "geosite.dat"})
	}
	config["env"] = map[string]any{"XRAY_LOCATION_ASSET": routing.AssetDir}
	config["geodata"] = map[string]any{"cron": "0 4 * * *", "assets": assets}
}

func makeConfigWithRoutingOptions(p Profile, dnsID string, customServers []string, fragmentation bool, outboundInterface string, routing routingOptions) ([]byte, error) {
	return makeConfigWithRoutingAndDoH(p, dnsID, customServers, "", fragmentation, outboundInterface, routing)
}

func makeConfigWithRoutingAndDoH(p Profile, dnsID string, customServers []string, dohURL string, fragmentation bool, outboundInterface string, routing routingOptions) ([]byte, error) {
	_, dns, err := selectedDNSWithDoH(dnsID, customServers, dohURL)
	if err != nil {
		return nil, err
	}
	outbound, err := configuredOutbound(p, "proxy", fragmentation)
	if err != nil {
		return nil, err
	}
	return marshalRuntimeConfigWithRouting([]any{outbound}, dns, outboundInterface, routing)
}

func makeAutoConfigWithOptions(profiles []Profile, dnsID string, customServers []string, fragmentation bool, outboundInterface string) ([]byte, error) {
	return makeAutoConfigWithRoutingOptions(profiles, dnsID, customServers, fragmentation, outboundInterface, routingOptions{})
}

func makeAutoConfigWithRoutingOptions(profiles []Profile, dnsID string, customServers []string, fragmentation bool, outboundInterface string, routing routingOptions) ([]byte, error) {
	return makeAutoConfigWithRoutingAndDoH(profiles, dnsID, customServers, "", fragmentation, outboundInterface, routing)
}

func makeAutoConfigWithRoutingAndDoH(profiles []Profile, dnsID string, customServers []string, dohURL string, fragmentation bool, outboundInterface string, routing routingOptions) ([]byte, error) {
	if len(profiles) == 0 {
		return nil, errors.New("для Auto не переданы серверы")
	}
	_, dns, err := selectedDNSWithDoH(dnsID, customServers, dohURL)
	if err != nil {
		return nil, err
	}
	outbounds := make([]any, 0, len(profiles))
	for _, profile := range profiles {
		outbound, err := configuredOutbound(profile, "auto-"+profile.ID, fragmentation)
		if err != nil {
			return nil, err
		}
		outbounds = append(outbounds, outbound)
	}
	config := runtimeConfigWithRouting(outbounds, dns, outboundInterface, routing)
	fallbackTag := "auto-" + profiles[0].ID
	strategy := routing.BalanceStrategy
	if strategy == "" {
		strategy = "leastping"
	}
	probeURL := primaryCheckURL
	if routing.UseBackupProbe {
		probeURL = backupCheckURL
	}
	config["observatory"] = map[string]any{
		"subjectSelector":   []string{"auto-"},
		"probeUrl":          probeURL,
		"probeInterval":     autoProbeInterval,
		"enableConcurrency": true,
	}
	rules := networkRules(dns, routing, true)
	if routing.Mode == "bypass" {
		rules = append(rules, routingSelectionRules(routing, "outboundTag", "direct")...)
	} else if routing.Mode == "proxy_only" {
		rules = append(rules, routingSelectionRules(routing, "balancerTag", "shadow-auto")...)
		rules = append(rules, map[string]any{"type": "field", "inboundTag": routing.inboundTags(), "outboundTag": "direct"})
	}
	if routing.Mode != "proxy_only" {
		rules = append(rules, map[string]any{"type": "field", "inboundTag": routing.inboundTags(), "balancerTag": "shadow-auto"})
	}
	// Internal health and public-IP requests must follow Auto, even in
	// proxy_only mode, without being matched by user bypass rules.
	rules = append(rules, map[string]any{"type": "field", "inboundTag": []string{probeInboundTag}, "balancerTag": "shadow-auto"})
	config["routing"] = map[string]any{
		"domainStrategy": routing.domainStrategy(),
		"rules":          rules,
		"balancers": []any{map[string]any{
			"tag":         "shadow-auto",
			"selector":    []string{"auto-"},
			"fallbackTag": fallbackTag,
			"strategy":    map[string]any{"type": strategy},
		}},
	}
	attachGeoDataConfig(config, routing)
	return json.Marshal(config)
}

func configuredOutbound(p Profile, tag string, fragmentation bool) (map[string]any, error) {
	outbound, err := cloneObject(p.Outbound)
	if err != nil {
		return nil, err
	}
	outbound["tag"] = tag
	if fragmentation && p.Protocol != "hysteria" {
		stream, _ := outbound["streamSettings"].(map[string]any)
		if stream == nil {
			stream = map[string]any{}
			outbound["streamSettings"] = stream
		}
		mask, _ := stream["finalmask"].(map[string]any)
		if mask == nil {
			mask = map[string]any{}
			stream["finalmask"] = mask
		}
		mask["tcp"] = []any{map[string]any{
			"type": "fragment",
			"settings": map[string]any{
				"packets":  "tlshello",
				"length":   "10-35",
				"delay":    "0-1",
				"maxSplit": "3-5",
			},
		}}
	}
	return outbound, nil
}

func runtimeConfig(outbounds []any, dns dnsPreset, outboundInterface string) map[string]any {
	return runtimeConfigWithRouting(outbounds, dns, outboundInterface, routingOptions{})
}

func runtimeConfigWithRouting(outbounds []any, dns dnsPreset, outboundInterface string, routing routingOptions) map[string]any {
	if outboundInterface == "" {
		outboundInterface = "auto"
	}
	// Keep a direct outbound available for domain split-routing. It is harmless
	// when the default full-VPN mode is selected because no rule points to it.
	runtimeOutbounds := make([]any, 0, len(outbounds)+2)
	runtimeOutbounds = append(runtimeOutbounds, outbounds...)
	direct := map[string]any{"tag": "direct", "protocol": "freedom", "settings": map[string]any{}}
	if routing.Managed {
		// Avoid a second lookup via the OS resolver, especially for split DNS.
		direct["streamSettings"] = map[string]any{"sockopt": map[string]any{"domainStrategy": "ForceIP"}}
	}
	runtimeOutbounds = append(runtimeOutbounds, direct)
	if (routing.Managed || dns.DoHURL != "") && !routing.Proxy {
		runtimeOutbounds = append(runtimeOutbounds, map[string]any{"tag": "dns-out", "protocol": "dns", "settings": map[string]any{}})
	}
	sniffing := map[string]any{"enabled": true, "destOverride": []string{"http", "tls", "quic"}}
	inbounds := []any{map[string]any{"tag": "tun-in", "protocol": "tun", "sniffing": sniffing, "settings": map[string]any{"name": "ShadowVPN", "desc": "ShadowVPN", "mtu": 1500, "gateway": []string{"172.31.255.1/30", "fd31:ffff::1/126"}, "dns": dns.Servers, "autoSystemRoutingTable": []string{"0.0.0.0/0", "::/0"}, "autoOutboundsInterface": outboundInterface}}}
	if routing.Proxy {
		// Loopback only: the system proxy points browsers and apps here.
		inbounds = []any{
			map[string]any{"tag": "socks-in", "protocol": "socks", "listen": "127.0.0.1", "port": localSocksPort, "sniffing": sniffing, "settings": map[string]any{"udp": true}},
			map[string]any{"tag": "http-in", "protocol": "http", "listen": "127.0.0.1", "port": localHTTPPort, "sniffing": sniffing, "settings": map[string]any{}},
		}
	}
	config := map[string]any{
		"log":       map[string]any{"loglevel": "warning", "access": "none"},
		"inbounds":  inbounds,
		"outbounds": runtimeOutbounds,
		"policy": map[string]any{"system": map[string]any{
			"statsInboundUplink":   true,
			"statsInboundDownlink": true,
		}},
		"stats": map[string]any{},
	}
	if routing.Network.Debug {
		config["log"] = map[string]any{"loglevel": "debug"}
	}
	if dns.DoHURL != "" || routing.Managed {
		config["dns"] = resolverConfig(dns, routing)
	}
	rules := networkRules(dns, routing, false)
	if routing.Mode != "full" && routing.hasSelectionRules() {
		if routing.Mode == "proxy_only" {
			rules = append(rules, routingSelectionRules(routing, "outboundTag", "proxy")...)
			rules = append(rules, map[string]any{"type": "field", "inboundTag": routing.inboundTags(), "outboundTag": "direct"})
		} else {
			rules = append(rules, routingSelectionRules(routing, "outboundTag", "direct")...)
		}
	}
	if len(rules) > 0 {
		config["routing"] = map[string]any{"domainStrategy": routing.domainStrategy(), "rules": rules}
	}
	attachGeoDataConfig(config, routing)
	return config
}

// Local ports of the system-proxy mode.
const (
	localSocksPort = 10808
	localHTTPPort  = 10809
)

func marshalRuntimeConfig(outbounds []any, dns dnsPreset, outboundInterface string) ([]byte, error) {
	return marshalRuntimeConfigWithRouting(outbounds, dns, outboundInterface, routingOptions{})
}

func marshalRuntimeConfigWithRouting(outbounds []any, dns dnsPreset, outboundInterface string, routing routingOptions) ([]byte, error) {
	return json.Marshal(runtimeConfigWithRouting(outbounds, dns, outboundInterface, routing))
}

func cloneObject(value map[string]any) (map[string]any, error) {
	encoded, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	var result map[string]any
	if err := json.Unmarshal(encoded, &result); err != nil {
		return nil, err
	}
	return result, nil
}
