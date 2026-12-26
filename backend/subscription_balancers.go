package main

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
)

// Xray selectors are tag prefixes. Only group sanitized proxy outbounds.
// Never import remote routing rules, direct fallbacks, listeners or probe URLs.
func groupXrayOutbounds(name string, peers []Profile, tags []string, balancers []any, skip func()) []Profile {
	if len(balancers) == 0 || len(peers) == 0 {
		return peers
	}
	grouped := make([]bool, len(peers))
	var result []Profile
	total := 0
	for _, raw := range balancers {
		b, _ := raw.(map[string]any)
		tag, _ := b["tag"].(string)
		selectors, _ := b["selector"].([]any)
		if text, ok := b["selector"].(string); ok {
			for _, prefix := range strings.Split(text, ",") {
				selectors = append(selectors, prefix)
			}
		}
		if len(selectors) == 0 {
			skip()
			continue
		}
		var members []Profile
		for i, peer := range peers {
			for _, value := range selectors {
				prefix, _ := value.(string)
				if prefix != "" && strings.HasPrefix(tags[i], prefix) {
					grouped[i] = true
					members = append(members, peer)
					break
				}
			}
		}
		members = uniqueProfiles(members)
		if len(members) == 0 {
			skip()
			continue
		}
		strategy, _ := b["strategy"].(map[string]any)
		kind, _ := strategy["type"].(string)
		kind = strings.ToLower(kind)
		switch kind {
		case "random", "roundrobin", "leastload", "leastping":
		case "":
			kind = "random" // Xray default
		default:
			kind = "leastping"
		}
		label := name
		if label == "" {
			label = tag
		} else if len(balancers) > 1 && tag != "" {
			label += " · " + tag
		}
		if label == "" {
			label = "Авто-выбор"
		}
		hash := sha256.New()
		hash.Write([]byte("balancer:" + kind + ":"))
		for _, member := range members {
			hash.Write([]byte(member.ID))
		}
		result = append(result, Profile{
			ID: hex.EncodeToString(hash.Sum(nil)[:12]), Name: label,
			Protocol: "xray", Transport: kind, Members: members, MemberCount: len(members),
		})
		total += len(members)
		if total > maxSubscriptionHosts {
			return result // rejected by the subscription endpoint limit
		}
	}
	for i, peer := range peers {
		if !grouped[i] {
			result = append(result, peer)
		}
	}
	return result
}

// Return only concrete outbounds. Built-in Auto and custom groups can include
// subscription balancers, but a selected subscription balancer is self-contained.
func connectionCandidates(profiles []Profile, id string, restriction []string) ([]Profile, string) {
	if !isAutoProfileID(id) {
		for _, p := range profiles {
			if p.ID == id {
				if len(p.Members) != 0 {
					return p.Members, p.Transport
				}
				return []Profile{p}, ""
			}
		}
		return nil, ""
	}
	selected := profilesByID(profiles, restriction)
	if id == autoNoRUProfileID {
		selected = withoutRussianProfiles(selected)
	}
	var peers []Profile
	for _, p := range selected {
		if len(p.Members) > 0 {
			peers = append(peers, p.Members...)
		} else {
			peers = append(peers, p)
		}
	}
	if id == autoNoRUProfileID {
		peers = withoutRussianProfiles(peers)
	}
	return uniqueProfiles(peers), "leastping"
}
