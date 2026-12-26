package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"strings"
	"sync"
	"unicode"

	"github.com/xtls/xray-core/core"
)

const (
	autoProfileID     = "000000000000000000000000"
	autoNoRUProfileID = "000000000000000000000001"
)

const probeInboundTag = "shadow-internal"
const autoProbeInterval = "30s"

type proxyEndpoint struct {
	Address string
	Port    int
}

func autoProfile() Profile {
	return Profile{
		ID:        autoProfileID,
		Name:      "Авто",
		Protocol:  "auto",
		Transport: "tcp",
		Auto:      true,
	}
}

func autoNoRUProfile() Profile {
	return Profile{
		ID:        autoNoRUProfileID,
		Name:      "Авто без РФ",
		Protocol:  "auto",
		Transport: "tcp",
		Auto:      true,
	}
}

func isAutoProfileID(id string) bool {
	return id == autoProfileID || id == autoNoRUProfileID
}

func isRussianProfile(profile Profile) bool {
	name := strings.ToLower(strings.TrimSpace(profile.Name))
	if strings.Contains(name, "🇷🇺") {
		return true
	}
	for _, field := range strings.FieldsFunc(name, func(r rune) bool { return !unicode.IsLetter(r) }) {
		switch field {
		case "ru", "rus", "russia", "россия", "рф":
			return true
		}
	}
	return false
}

func withoutRussianProfiles(profiles []Profile) []Profile {
	result := make([]Profile, 0, len(profiles))
	for _, profile := range profiles {
		if !isRussianProfile(profile) {
			result = append(result, profile)
		}
	}
	return result
}

func profilesForRenderer(profiles []Profile) []Profile {
	result := make([]Profile, 0, len(profiles)+2)
	for _, group := range []Profile{autoProfile(), autoNoRUProfile()} {
		peers, _ := connectionCandidates(profiles, group.ID, nil)
		group.MemberCount = len(peers)
		result = append(result, group)
	}
	return append(result, profiles...)
}

func fastestProfile(profiles []Profile, results []PingResult) (int, PingResult, bool) {
	byID := make(map[string]PingResult, len(results))
	for _, result := range results {
		byID[result.ID] = result
	}
	bestIndex := -1
	best := PingResult{}
	for index, profile := range profiles {
		result, exists := byID[profile.ID]
		if !exists || !result.Available || result.LatencyMS < 1 {
			continue
		}
		if bestIndex == -1 || result.LatencyMS < best.LatencyMS {
			bestIndex = index
			best = result
		}
	}
	return bestIndex, best, bestIndex >= 0
}

func pingProfilesWithAuto(parent context.Context, profiles []Profile) []PingResult {
	return pingProfilesWithAutoMethod(parent, profiles, "tcp")
}

func pingProfilesWithAutoMethod(parent context.Context, profiles []Profile, method string) []PingResult {
	return pingProfilesWithAutoMethodOptions(parent, profiles, method, pingOptions{})
}

func pingProfilesWithAutoMethodOptions(parent context.Context, profiles []Profile, method string, options pingOptions) []PingResult {
	// Probe a shared outbound once, then map it to its visible aliases and
	// compute each subscription balancer's best latency from its own members.
	peers, _ := connectionCandidates(profiles, autoProfileID, nil)
	byID := make(map[string]PingResult, len(peers))
	for _, sample := range pingProfilesWithMethodOptions(parent, peers, method, options) {
		byID[sample.ID] = sample
	}
	best := func(id string, members []Profile) PingResult {
		result := PingResult{ID: id}
		for _, member := range members {
			sample := byID[member.connectionID()]
			if sample.Available && (!result.Available || sample.LatencyMS < result.LatencyMS) {
				result.Available, result.LatencyMS = true, sample.LatencyMS
			}
		}
		return result
	}
	noRU, _ := connectionCandidates(profiles, autoNoRUProfileID, nil)
	results := []PingResult{best(autoProfileID, peers), best(autoNoRUProfileID, noRU)}
	for _, p := range profiles {
		if len(p.Members) > 0 {
			results = append(results, best(p.ID, p.Members))
		} else {
			sample := byID[p.connectionID()]
			sample.ID = p.ID
			results = append(results, sample)
		}
	}
	return results
}

// prepareAutoProfiles puts the fastest reachable profile first, then resolves
// every candidate before TUN takes over system routing. Xray can therefore
// observe all Auto candidates without creating a DNS bootstrap loop.
func prepareAutoProfiles(ctx context.Context, profiles []Profile, results []PingResult) ([]Profile, []proxyEndpoint, []string, error) {
	selectedIndex, _, ok := fastestProfile(profiles, results)
	if !ok {
		return nil, nil, nil, errors.New("Авто не нашёл доступных серверов. Запустите проверку задержки")
	}

	byID := make(map[string]PingResult, len(results))
	for _, result := range results {
		byID[result.ID] = result
	}
	order := make([]int, 0, len(profiles))
	order = append(order, selectedIndex)
	for index := range profiles {
		if index != selectedIndex {
			order = append(order, index)
		}
	}

	prepared := make([]Profile, 0, len(profiles))
	endpoints := make([]proxyEndpoint, 0, len(profiles))
	warnings := make([]string, 0)
	seenEndpoints := make(map[proxyEndpoint]struct{}, len(profiles))
	// Resolve concurrently but commit in subscription order so ties and the
	// fallback tag remain deterministic. Results are scoped to this attempt.
	type outcome struct {
		profile Profile
		err     error
	}
	outcomes := make([]outcome, len(order))
	var wg sync.WaitGroup
	jobs := make(chan int)
	for range min(8, len(order)) {
		wg.Go(func() {
			for index := range jobs {
				profile := profiles[index]
				resolvedAddress := strings.TrimSpace(byID[profile.ID].ResolvedAddress)
				var resolved Profile
				var err error
				if net.ParseIP(resolvedAddress) != nil {
					originalHost := strings.TrimSpace(profile.Address)
					if net.ParseIP(originalHost) != nil {
						originalHost = ""
					}
					resolved, err = profileWithEndpoint(profile, resolvedAddress, originalHost)
				} else {
					resolved, _, err = resolveProfileEndpoint(ctx, profile)
				}
				outcomes[index] = outcome{resolved, err}
			}
		})
	}
	for _, index := range order {
		jobs <- index
	}
	close(jobs)
	wg.Wait()
	for position, index := range order {
		profile := profiles[index]
		resolved, err := outcomes[index].profile, outcomes[index].err
		if err != nil {
			if position == 0 {
				return nil, nil, warnings, err
			}
			warnings = append(warnings, profile.Name)
			continue
		}
		// A malformed secondary outbound would otherwise prevent the entire
		// pool from starting. Successful probes already loaded their config.
		if !byID[profile.ID].Available && !validOutbound(resolved) {
			warnings = append(warnings, profile.Name)
			continue
		}
		prepared = append(prepared, resolved)
		endpoint := proxyEndpoint{Address: resolved.Address, Port: resolved.Port}
		if _, exists := seenEndpoints[endpoint]; !exists {
			seenEndpoints[endpoint] = struct{}{}
			endpoints = append(endpoints, endpoint)
		}
	}
	return prepared, endpoints, warnings, nil
}

func validOutbound(profile Profile) bool {
	out, err := configuredOutbound(profile, "probe", false)
	if err != nil {
		return false
	}
	data, err := json.Marshal(map[string]any{"outbounds": []any{out}})
	if err != nil {
		return false
	}
	_, err = core.LoadConfig("json", bytes.NewReader(data))
	return err == nil
}

func rememberCandidate(recent []string, id string) []string {
	next := []string{id}
	for _, other := range recent {
		if other != id && len(next) < 6 {
			next = append(next, other)
		}
	}
	return next
}

func prioritizeCandidates(profiles []Profile, recent []string) []Profile {
	prioritized := make([]Profile, 0, len(profiles))
	used := make(map[string]bool)
	for _, id := range recent {
		for _, p := range profiles {
			if p.ID == id && !used[id] {
				prioritized = append(prioritized, p)
				used[id] = true
				break
			}
		}
	}
	for _, p := range profiles {
		if !used[p.ID] {
			prioritized = append(prioritized, p)
		}
	}
	return prioritized
}
