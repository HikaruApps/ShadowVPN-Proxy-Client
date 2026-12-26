package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/xtls/xray-core/core"
)

type PingResult struct {
	backupProbe     bool
	ID              string `json:"id"`
	LatencyMS       int64  `json:"latencyMs,omitempty"`
	Available       bool   `json:"available"`
	ResolvedAddress string `json:"-"`
}

type pingOptions struct {
	backupProbe       *bool
	Run               uint32
	progress          chan<- PingResult
	Fragmentation     bool
	OutboundInterface string
	AllowEndpoint     func(proxyEndpoint) error
}

func endpointFromOutbound(out map[string]any) (string, int) {
	server := outboundServer(out)
	if server == nil {
		return "", 0
	}
	address, _ := server["address"].(string)
	return address, integerValue(server["port"])
}

// outboundServer returns the object that holds address/port. Xray accepts both
// the flat form (settings.address, used by hysteria and newer Xray JSON
// exports such as Remnawave) and the legacy vnext/servers arrays.
func outboundServer(out map[string]any) map[string]any {
	settings, _ := out["settings"].(map[string]any)
	if settings == nil {
		return nil
	}
	if _, flat := settings["address"]; flat {
		return settings
	}
	protocol, _ := out["protocol"].(string)
	key := "servers"
	if protocol == "vless" || protocol == "vmess" {
		key = "vnext"
	}
	raw, _ := settings[key].([]any)
	if len(raw) == 0 {
		return nil
	}
	server, _ := raw[0].(map[string]any)
	return server
}

func integerValue(value any) int {
	switch value := value.(type) {
	case int:
		return value
	case float64:
		return int(value)
	case json.Number:
		result, _ := strconv.Atoi(value.String())
		return result
	case string:
		result, _ := strconv.Atoi(value)
		return result
	default:
		return 0
	}
}

func tcpPing(ctx context.Context, address string, port int) (int64, error) {
	latency, _, err := tcpPingEndpoint(ctx, address, port)
	return latency, err
}

func tcpPingEndpoint(ctx context.Context, address string, port int) (int64, string, error) {
	return tcpPingEndpointWithOptions(ctx, address, port, pingOptions{})
}

func tcpPingEndpointWithOptions(ctx context.Context, address string, port int, options pingOptions) (int64, string, error) {
	if address == "" || port < 1 || port > 65535 {
		return 0, "", fmt.Errorf("missing endpoint")
	}
	if options.AllowEndpoint != nil {
		if err := options.AllowEndpoint(proxyEndpoint{Address: address, Port: port}); err != nil {
			return 0, "", err
		}
	}
	dialer, err := interfaceDialer(options.OutboundInterface, 2500*time.Millisecond)
	if err != nil {
		return 0, "", err
	}
	started := time.Now()
	connection, err := dialer.DialContext(
		ctx,
		"tcp",
		net.JoinHostPort(address, strconv.Itoa(port)),
	)
	if err != nil {
		return 0, "", err
	}
	resolvedAddress := ""
	if remote, ok := connection.RemoteAddr().(*net.TCPAddr); ok && remote.IP != nil {
		resolvedAddress = remote.IP.String()
	}
	_ = connection.Close()
	latency := time.Since(started).Milliseconds()
	if latency < 1 {
		latency = 1
	}
	return latency, resolvedAddress, nil
}

func pingProfiles(parent context.Context, profiles []Profile) []PingResult {
	return pingProfilesWithMethod(parent, profiles, "tcp")
}

func httpPingProfile(ctx context.Context, profile Profile, method string) (int64, string, error) {
	return httpPingProfileWithOptions(ctx, profile, method, pingOptions{})
}

func httpPingProfileWithOptions(ctx context.Context, profile Profile, method string, options pingOptions) (int64, string, error) {
	resolved, bootstrap, err := resolveProfileEndpoint(ctx, profile)
	if err != nil {
		return 0, "", err
	}
	// A dual-stack DNS response does not imply both families are reachable.
	// Try one alternate family within the same overall Auto deadline.
	if method == "auto" {
		for _, address := range bootstrap.Candidates[1:] {
			if (net.ParseIP(address).To4() == nil) == (net.ParseIP(resolved.Address).To4() == nil) {
				continue
			}
			first, cancel := context.WithTimeout(ctx, 4*time.Second)
			ms, ip, probeErr := httpPingResolved(first, resolved, method, options)
			cancel()
			if probeErr == nil || ctx.Err() != nil {
				return ms, ip, probeErr
			}
			resolved, err = profileWithEndpoint(profile, address, bootstrap.OriginalAddress)
			if err != nil {
				return 0, "", err
			}
			break
		}
	}
	return httpPingResolved(ctx, resolved, method, options)
}

func httpPingResolved(ctx context.Context, resolved Profile, method string, options pingOptions) (int64, string, error) {
	if options.AllowEndpoint != nil {
		if err := options.AllowEndpoint(proxyEndpoint{Address: resolved.Address, Port: resolved.Port}); err != nil {
			return 0, "", err
		}
	}
	outbound, err := configuredOutbound(resolved, "probe", options.Fragmentation)
	if err != nil {
		return 0, "", err
	}
	if options.OutboundInterface != "" {
		stream := nestedMap(outbound, "streamSettings")
		sockopt := nestedMap(stream, "sockopt")
		sockopt["interface"] = options.OutboundInterface
	}
	config, err := json.Marshal(map[string]any{
		"log":       map[string]any{"loglevel": "none"},
		"outbounds": []any{outbound},
	})
	if err != nil {
		return 0, "", err
	}
	parsed, err := core.LoadConfig("json", bytes.NewReader(config))
	if err != nil {
		return 0, "", err
	}
	instance, err := core.New(parsed)
	if err != nil {
		return 0, "", err
	}
	defer instance.Close()
	if err = instance.Start(); err != nil {
		return 0, "", err
	}
	// Dial through this candidate directly. There is no temporary listening
	// port to race with another worker or a local application.
	transport := &http.Transport{
		DialContext: instanceDial(instance), DisableKeepAlives: true,
		TLSHandshakeTimeout: 5 * time.Second, ResponseHeaderTimeout: 7 * time.Second,
	}
	defer transport.CloseIdleConnections()
	if method == "auto" {
		started := time.Now()
		backup, err := checkConnectivity(ctx, transport, 9*time.Second)
		if err != nil {
			return 0, "", err
		}
		if options.backupProbe != nil {
			*options.backupProbe = backup
		}
		return max(1, time.Since(started).Milliseconds()), resolved.Address, nil
	}
	client := &http.Client{Transport: transport, Timeout: 9 * time.Second}
	request, err := http.NewRequestWithContext(ctx, strings.ToUpper(method), primaryCheckURL, nil)
	if err != nil {
		return 0, "", err
	}
	request.Header.Set("User-Agent", "shadowvpn-probe/1")
	started := time.Now()
	response, err := client.Do(request)
	if err != nil {
		return 0, "", err
	}
	defer response.Body.Close()
	if method == "get" {
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
	}
	if response.StatusCode < 200 || response.StatusCode >= 500 {
		return 0, "", fmt.Errorf("probe returned HTTP %d", response.StatusCode)
	}
	latency := time.Since(started).Milliseconds()
	if latency < 1 {
		latency = 1
	}
	return latency, resolved.Address, nil
}

func pingProfilesWithMethod(parent context.Context, profiles []Profile, method string) []PingResult {
	return pingProfilesWithMethodOptions(parent, profiles, method, pingOptions{})
}

func pingProfilesWithMethodOptions(parent context.Context, profiles []Profile, method string, options pingOptions) []PingResult {
	timeout := 45 * time.Second
	if method == "auto" {
		timeout = 15 * time.Second
	}
	ctx, cancel := context.WithTimeout(parent, timeout)
	var firstSuccess sync.Once
	var grace *time.Timer
	defer cancel()
	results := make([]PingResult, len(profiles))
	jobs := make(chan int)
	workers := 32
	if method != "tcp" {
		workers = 6
	}
	if len(profiles) < workers {
		workers = len(profiles)
	}
	var group sync.WaitGroup
	for range workers {
		group.Add(1)
		go func() {
			defer group.Done()
			for index := range jobs {
				profile := profiles[index]
				var latency int64
				var backup bool
				var resolvedAddress string
				var err error
				if ctx.Err() != nil {
					err = ctx.Err()
				} else if method == "head" || method == "get" || method == "auto" {
					candidate := options
					candidate.backupProbe = &backup
					latency, resolvedAddress, err = httpPingProfileWithOptions(ctx, profile, method, candidate)
					// Compare actual tunnel latency without waiting for every dead
					// endpoint. Xray keeps observing the rest after startup.
					if method == "auto" && err == nil {
						firstSuccess.Do(func() { grace = time.AfterFunc(1500*time.Millisecond, cancel) })
					}
				} else {
					if options.OutboundInterface != "" {
						var resolved Profile
						resolved, _, err = resolveProfileEndpoint(ctx, profile)
						if err == nil {
							latency, resolvedAddress, err = tcpPingEndpointWithOptions(ctx, resolved.Address, resolved.Port, options)
						}
					} else {
						latency, resolvedAddress, err = tcpPingEndpointWithOptions(ctx, profile.Address, profile.Port, options)
					}
				}
				results[index] = PingResult{ID: profile.ID, LatencyMS: latency, Available: err == nil, backupProbe: backup, ResolvedAddress: resolvedAddress}
				if options.progress != nil && ctx.Err() == nil {
					options.progress <- results[index]
				}
			}
		}()
	}
	for index := range profiles {
		select {
		case jobs <- index:
		case <-ctx.Done():
			results[index] = PingResult{ID: profiles[index].ID}
		}
	}
	close(jobs)
	group.Wait()
	if grace != nil {
		grace.Stop()
	}
	return results
}

// Only the worker loop manipulates cancellation. Drain the probe goroutines
// before closing a WFP guard or replacing the subscription.
func (w *worker) stopPing() {
	if w.pingCancel != nil {
		w.pingCancel()
		<-w.pingDone
		w.pingCancel = nil
		w.pingRun = 0
	}
}
func (w *worker) startPing(parent context.Context, id int, method string, options pingOptions) {
	ctx, cancel := context.WithCancel(parent)
	done := make(chan struct{})
	w.pingDone, w.pingCancel, w.pingRun = done, cancel, options.Run
	profiles := w.profiles
	go func() {
		defer close(done)
		defer cancel()
		ctx = context.WithValue(ctx, endpointCacheKey{}, &endpointLookups{})
		// One bounded queue per run. Stop the reporter before sending the final
		// reply, so a delayed event cannot outlive its request on the wire.
		updates := make(chan PingResult, 32)
		reported := make(chan struct{})
		if options.Run != 0 {
			options.progress = updates
			go func() {
				defer close(reported)
				w.reportPing(ctx, options.Run, updates)
			}()
		}
		results := pingProfilesWithAutoMethodOptions(ctx, profiles, method, options)
		if options.Run != 0 {
			close(updates)
			<-reported
		}
		if ctx.Err() != nil {
			w.send(map[string]any{"id": id, "ok": false, "error": "Проверка отменена"})
			return
		}
		w.send(map[string]any{"id": id, "ok": true, "result": results})
	}()
}

// The final reply contains every result, including the last partial batch.
func (w *worker) reportPing(ctx context.Context, run uint32, updates <-chan PingResult) {
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	batch := make([]PingResult, 0, 32)
	for {
		select {
		case sample, ok := <-updates:
			if !ok {
				return
			}
			batch = append(batch, sample)
		case <-ticker.C:
			if len(batch) > 0 && ctx.Err() == nil {
				w.send(map[string]any{"event": "ping", "run": run, "samples": batch})
				batch = batch[:0]
			}
		}
	}
}
