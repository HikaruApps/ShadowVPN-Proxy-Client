package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"strings"
	"testing"

	"github.com/xtls/xray-core/core"
)

const fiTCP = `{"tag":"proxy","protocol":"vless","settings":{"address":"fi.example","port":443,"id":"11111111-1111-4111-8111-111111111111","encryption":"none"}}`
const fiGRPC = `{"tag":"proxy-2","protocol":"vless","settings":{"address":"fi.example","port":2053,"id":"11111111-1111-4111-8111-111111111111","encryption":"none"},"streamSettings":{"network":"grpc","grpcSettings":{"serviceName":"grpc"}}}`
const xrayGroupFeed = `[
  {"remarks":"🇪🇺 Авто-выбор🚀","outbounds":[` + fiTCP + `,` + fiGRPC + `,{"tag":"proxy-local","protocol":"freedom"}],
   "routing":{"balancers":[{"tag":"bal","selector":["proxy","proxy-2"],"strategy":{"type":"leastPing"},"fallbackTag":"proxy-local"}],
              "rules":[{"balancerTag":"bal","network":"tcp,udp"}]},
   "observatory":{"probeUrl":"https://untrusted.example/"}},
  {"remarks":"Финляндия TCP","outbounds":[` + fiTCP + `]},
  {"remarks":"Копия TCP","outbounds":[` + fiTCP + `]},
  {"remarks":"Финляндия gRPC","outbounds":[` + fiGRPC + `]}
]`

func TestXraySubscriptionBalancerAndStandaloneHosts(t *testing.T) {
	for _, strategy := range []string{"leastPing", "leastLoad", "random", "roundRobin"} {
		t.Run(strategy, func(t *testing.T) {
			feed := strings.Replace(xrayGroupFeed, "leastPing", strategy, 1)
			profiles, err := parseSubscription([]byte(feed))
			if err != nil || len(profiles) != 4 {
				t.Fatalf("profiles=%d err=%v", len(profiles), err)
			}
			group := profiles[0]
			if group.Name != "🇪🇺 Авто-выбор🚀" || group.MemberCount != 2 || profiles[1].Name != "Финляндия TCP" || profiles[1].ID == profiles[2].ID || profiles[3].Port != 2053 {
				t.Fatal("lost a standalone host or exposed a group member")
			}
			public, _ := json.Marshal(profilesForRenderer(profiles))
			for _, secret := range []string{"fi.example", "11111111-", "proxy-2"} {
				if bytes.Contains(public, []byte(secret)) {
					t.Fatalf("leaked member data in %s", public)
				}
			}
			peers, kind := connectionCandidates(profiles, group.ID, []string{profiles[3].ID})
			if len(peers) != 2 || kind != strings.ToLower(strategy) {
				t.Fatalf("members=%d kind=%s", len(peers), kind)
			}
			auto, _ := connectionCandidates(profiles, autoProfileID, nil)
			if len(auto) != 2 {
				t.Fatalf("built-in Auto repeated shared peers: %d", len(auto))
			}
			if got, err := diagnoseCandidates(profiles, group.ID, nil); err != nil || len(got) != 2 {
				t.Fatalf("diagnose members=%d err=%v", len(got), err)
			}
			cfg, err := makeAutoConfigWithRoutingOptions(peers, "cloudflare", nil, false, "auto", routingOptions{BalanceStrategy: kind})
			if err != nil || bytes.Contains(cfg, []byte("untrusted.example")) || bytes.Contains(cfg, []byte("proxy-local")) || !bytes.Contains(cfg, []byte(`"strategy":{"type":"`+kind+`"}`)) {
				t.Fatalf("incorrect strategy or untrusted settings, err=%v", err)
			}
			if _, err := core.LoadConfig("json", bytes.NewReader(cfg)); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestXraySelectorScope(t *testing.T) {
	body := `{"outbounds":[` + fiTCP + `,` + fiGRPC + `],"routing":{"balancers":[{"tag":"test","selector":"proxy-2"},{"tag":"missing","selector":["bad"]}]}}`
	var skipped int
	ps, err := parseSubscriptionWithStats([]byte(body), &skipped)
	if err != nil || skipped != 1 || len(ps) != 2 || ps[0].MemberCount != 1 || ps[0].Members[0].Port != 2053 || ps[1].Port != 443 {
		t.Fatalf("unexpected selector result count=%d skipped=%d err=%v", len(ps), skipped, err)
	}
}

func TestDuplicatesPerSubscriptionAndCache(t *testing.T) {
	useTempSubscriptionCache(t)
	urls := []string{"https://one.example/sub", "https://two.example/sub"}
	for _, url := range urls {
		if err := saveSubscriptionCache(url, []byte(xrayGroupFeed), subscriptionMetadata{}); err != nil {
			t.Fatal(err)
		}
	}
	load := func(filters []bool, n, m int) []Profile {
		ps, status, skipped, err := fetchSubscriptions(context.Background(), urls, filters, true, nil)
		if err != nil || skipped != 0 || len(ps) != n+m || status[0].Profiles != n || status[1].Profiles != m {
			t.Fatalf("got profiles=%d status=%v err=%v", len(ps), status, err)
		}
		seen := map[string]bool{}
		for _, p := range ps {
			if len(p.ID) != 24 || seen[p.ID] {
				t.Fatalf("invalid or repeated id %q", p.ID)
			}
			seen[p.ID] = true
		}
		return ps
	}
	before := load(nil, 4, 4)
	filtered := load([]bool{true, false}, 3, 4)
	if filtered[1].ID != before[1].ID || filtered[2].Name != "Финляндия gRPC" {
		t.Fatal("deduplication removed a distinct transport or changed the original ID")
	}
	for i, p := range filtered[3:] {
		if p.ID != before[4+i].ID {
			t.Fatal("filtering the first subscription changed the second one's IDs")
		}
	}
	load([]bool{false, true}, 4, 3)
	after := load(nil, 4, 4)
	for i := range before {
		if before[i].ID != after[i].ID {
			t.Fatal("IDs changed after reloading")
		}
	}
}

func TestSharedBalancerPing(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	peer := Profile{ID: "fi", Address: "127.0.0.1", Port: listener.Addr().(*net.TCPAddr).Port}
	group := Profile{ID: "pool", Members: []Profile{peer}, MemberCount: 1}
	profiles := []Profile{group, peer, peer}
	make(profileOccurrences).assign(profiles)
	progress := make(chan PingResult, 4)
	got := pingProfilesWithAutoMethodOptions(context.Background(), profiles, "tcp", pingOptions{progress: progress})
	if len(got) != 5 || len(progress) != 1 {
		t.Fatalf("probes=%d rows=%d", len(progress), len(got))
	}
	for i, p := range profilesForRenderer(profiles) {
		if got[i].ID != p.ID || !got[i].Available || got[i].LatencyMS != got[0].LatencyMS {
			t.Fatal("missing visible result for shared peer")
		}
	}
}
