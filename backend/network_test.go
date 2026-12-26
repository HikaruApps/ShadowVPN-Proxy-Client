package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/routing"
	routes "github.com/xtls/xray-core/features/routing/session"
)

func TestNetworkDecisions(t *testing.T) {
	p, err := parseURI(sample)
	if err != nil {
		t.Fatal(err)
	}
	for _, auto := range []bool{false, true} {
		for _, proxy := range []bool{false, true} {
			for _, mode := range []string{"bypass", "proxy_only"} {
				r, err := newRoutingOptions(mode, []string{"example.org", "full:local.test"}, "", "")
				if err != nil {
					t.Fatal(err)
				}
				r.Proxy = proxy
				err = r.configureNetwork(networkOptions{LAN: true, BackupDoH: "https://dns.test", DirectDNS: "192.168.1.1"}, false)
				if err != nil {
					t.Fatal(err)
				}
				var data []byte
				vpn := "proxy"
				if auto {
					data, err = makeAutoConfigWithRoutingAndDoH([]Profile{p}, "custom-doh", nil, "https://primary.test", false, "auto", r)
					vpn = "auto-" + p.ID
				} else {
					data, err = makeConfigWithRoutingAndDoH(p, "custom-doh", nil, "https://primary.test", false, "auto", r)
				}
				if err != nil {
					t.Fatal(err)
				}
				var cfg map[string]any
				if err = json.Unmarshal(data, &cfg); err != nil {
					t.Fatal(err)
				}
				dns := cfg["dns"].(map[string]any)
				servers := dns["servers"].([]any)
				if len(servers) != 3 || dns["disableFallbackIfMatch"] != true || servers[0].(map[string]any)["skipFallback"] != (map[bool]any{true: true, false: nil})[mode == "proxy_only"] {
					t.Fatal("split resolver or backup missing")
				}
				if _, err = core.LoadConfig("json", bytes.NewReader(data)); err != nil {
					t.Fatal(err)
				}
				delete(cfg, "inbounds")
				dns["hosts"] = map[string]string{"full:www.example.org": "192.0.2.1", "full:other.test": "192.0.2.2"}
				data, _ = json.Marshal(cfg)
				conf, err := core.LoadConfig("json", bytes.NewReader(data))
				if err != nil {
					t.Fatal(err)
				}
				instance, err := core.New(conf)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { instance.Close() })
				w := worker{instance: instance, lastConnect: &request{ConnectionMode: map[bool]string{true: "proxy", false: "tun"}[proxy]}, profiles: []Profile{p}}
				for host, direct := range map[string]bool{"172.20.1.2": true, "fd01::5": true, "172.200.1.1": mode == "proxy_only", "www.example.org": mode == "bypass", "other.test": mode == "proxy_only"} {
					got, err := w.checkRoute(host)
					if err != nil || got["direct"] != direct {
						t.Fatalf("auto=%v proxy=%v mode=%s host=%s got=%v err=%v", auto, proxy, mode, host, got, err)
					}
					if host == "www.example.org" && got["rule"] != "domain:example.org" {
						t.Fatal(got)
					}
				}
				router := instance.GetFeature(routing.RouterType()).(routing.Router)
				tags := map[string]string{"vpn-dns": vpn, "direct-dns": "direct"}
				if !proxy {
					tags["tun-in"] = "dns-out"
				}
				for tag, target := range tags {
					route, err := router.PickRoute(&routes.Context{Inbound: &session.Inbound{Tag: tag}, Outbound: &session.Outbound{Target: xnet.UDPDestination(xnet.ParseAddress("192.168.0.1"), 53)}})
					if err != nil || route.GetOutboundTag() != target {
						t.Fatalf("dns %s: %v %v", tag, route, err)
					}
				}
			}
		}
	}
}

func TestInvalidNetworkOverrides(t *testing.T) {
	for _, tc := range []struct {
		options networkOptions
		kill    bool
	}{
		{networkOptions{LAN: true}, true}, {networkOptions{LAN: true}, false}, {networkOptions{BackupDoH: "http://dns.test"}, false}, {networkOptions{DirectDNS: "192.168.1.1"}, false},
	} {
		r := routingOptions{Mode: "proxy_only", IPRules: []string{"172.20.0.0/16"}}
		if err := r.configureNetwork(tc.options, tc.kill); err == nil {
			t.Fatal(tc)
		}
	}
}

func TestProxyRestoreOwnership(t *testing.T) {
	prev := savedProxy{HasAuto: true, AutoURL: "https://example.test/config.pac"}
	ours := appProxy(10809, 10808, true)
	s := proxySnapshot{prev, ours}
	if strings.Contains(ours.Override, "172.2*") || s.restore(ours) != prev {
		t.Fatal("proxy restore failed")
	}
	changed := ours
	changed.Server = "company.test:80"
	if s.restore(changed) != changed {
		t.Fatal("overwrote a replacement proxy")
	}
	changed = ours
	changed.Override = "example.test"
	if s.restore(changed).Override != changed.Override {
		t.Fatal("overwrote exceptions")
	}
}

func TestVaultRecovery(t *testing.T) {
	file := filepath.Join(t.TempDir(), "vault")
	old := vaultPath
	vaultPath = func() (string, error) { return file, nil }
	defer func() { vaultPath = old }()
	data := `{"value":"ok"}`
	if err := saveVault(data); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte("broken"), 0600); err != nil {
		t.Fatal(err)
	}
	if v, err := loadVault(); err != nil || v != data {
		t.Fatal(v, err)
	}
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	if v, err := loadVault(); err != nil || v != data {
		t.Fatal(v, err)
	}
	if err := saveVault(""); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(file + ".bak"); !os.IsNotExist(err) {
		t.Fatal("backup remains")
	}
}

func TestCoalesceDNSAndPreferIPv6(t *testing.T) {
	old := lookupEndpointIPs
	defer func() { lookupEndpointIPs = old }()
	var count atomic.Int32
	lookupEndpointIPs = func(context.Context, string) ([]net.IPAddr, error) {
		count.Add(1)
		return []net.IPAddr{{IP: net.ParseIP("192.0.2.1")}, {IP: net.ParseIP("2001:db8::1")}}, nil
	}
	p, _ := parseURI(sample)
	other, _ := parseURI(strings.Replace(sample, ":443", ":8443", 1))
	ctx := context.WithValue(context.Background(), endpointCacheKey{}, &endpointLookups{preferIPv6: true})
	prepared, _, _, err := prepareAutoProfiles(ctx, []Profile{p, other}, []PingResult{{ID: p.ID, LatencyMS: 42, Available: true}})
	if err != nil || count.Load() != 1 || len(prepared) != 2 || prepared[0].Address != "2001:db8::1" {
		t.Fatal(count.Load(), err)
	}
}

func TestSwitchWithinPool(t *testing.T) {
	first, err := parseURI(sample)
	if err != nil {
		t.Fatal(err)
	}
	second, err := parseURI(strings.Replace(sample, ":443", ":8443", 1))
	if err != nil || first.ID == second.ID {
		t.Fatal("need two peers")
	}
	pool := []Profile{first, second}
	data, err := makeAutoConfigWithRoutingOptions(pool, "cloudflare", nil, false, "auto", routingOptions{Mode: "full", Proxy: true, Managed: true})
	if err != nil {
		t.Fatal(err)
	}
	conf, err := core.LoadConfig("json", bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	conf.Inbound = nil
	instance, err := core.New(conf)
	if err != nil {
		t.Fatal(err)
	}
	defer instance.Close()
	w := worker{pool: pool, profiles: pool, instance: instance, lastConnect: &request{Method: "connect", ProfileID: autoProfileID, ConnectionMode: "proxy"}}
	w.setActiveProfile(first)
	target := request{Method: "switch", ProfileID: second.ID, ConnectionMode: "proxy"}
	router := instance.GetFeature(routing.RouterType()).(routing.BalancerOverrider)
	for _, success := range []bool{false, true} {
		handled, err := w.switchInPool(context.Background(), target, func(ctx context.Context) error {
			if session.GetForcedOutboundTagFromContext(ctx) != "auto-"+second.ID {
				t.Fatal("probed wrong peer")
			}
			if !success {
				return errors.New("offline")
			}
			return nil
		})
		if !handled || (err == nil) != success || w.instance != instance {
			t.Fatalf("handled=%v err=%v", handled, err)
		}
		got, err := router.GetOverrideTarget("shadow-auto")
		if err != nil {
			t.Fatal(err)
		}
		if !success {
			if got != "" || w.lastConnect.ProfileID != autoProfileID || w.currentActiveProfile().ProfileID != first.ID {
				t.Fatal("failed probe changed live session")
			}
		} else if got != "auto-"+second.ID || w.lastConnect.ProfileID != second.ID || w.currentActiveProfile().ProfileID != second.ID {
			t.Fatal("new peer not selected")
		}
	}
	target.Network.Debug = true
	if handled, _ := w.switchInPool(context.Background(), target, nil); handled {
		t.Fatal("skipped config rebuild")
	}
}

func TestPingCanBeInterrupted(t *testing.T) {
	old := lookupEndpointIPs
	defer func() { lookupEndpointIPs = old }()
	entered := make(chan struct{})
	lookupEndpointIPs = func(ctx context.Context, host string) ([]net.IPAddr, error) {
		close(entered)
		<-ctx.Done()
		return nil, ctx.Err()
	}
	p, err := parseURI(sample)
	if err != nil {
		t.Fatal(err)
	}
	var buffer bytes.Buffer
	w := worker{profiles: []Profile{p}, enc: json.NewEncoder(&buffer)}
	w.startPing(context.Background(), 37, "head", pingOptions{})
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("probe did not start")
	}
	w.stopPing()
	var reply struct {
		ID    int
		OK    bool
		Error string
	}
	if json.Unmarshal(buffer.Bytes(), &reply) != nil || reply.ID != 37 || reply.OK || reply.Error == "" {
		t.Fatal(buffer.String())
	}
}

func TestGuardSurvivesOnlyPreservingClose(t *testing.T) {
	w := worker{guardProfiles: []Profile{{ID: "known"}}}
	if err := w.closeTunnel(true); err != nil || len(w.guardProfiles) != 1 {
		t.Fatal("lost endpoints during reconnect")
	}
	if err := w.close(); err != nil || w.guardProfiles != nil {
		t.Fatal("retained endpoints across sessions")
	}
}

func TestDisconnectInterruptsRetryOnly(t *testing.T) {
	var w worker
	parent, cancel := context.WithCancel(context.Background())
	defer cancel()
	attempt, finish := w.beginRetry(parent)
	go w.interruptRetry()
	select {
	case <-attempt.Done():
	case <-time.After(time.Second):
		t.Fatal("disconnect did not interrupt retry")
	}
	finish()
	if parent.Err() != nil {
		t.Fatal("canceled worker instead of attempt")
	}
	w.interruptRetry()
	next, end := w.beginRetry(parent)
	defer end()
	if next.Err() != nil {
		t.Fatal("new attempt was interrupted")
	}
}

func TestProxyPreservedOnlyDuringHandoff(t *testing.T) {
	calls := 0
	w := worker{proxyRestore: func() error { calls++; return nil }}
	if err := w.closeTunnel(true); err != nil || calls != 0 {
		t.Fatal("restored proxy during handoff")
	}
	if err := w.close(); err != nil || calls != 1 {
		t.Fatal("proxy not restored after handoff")
	}
	if err := w.close(); err != nil || calls != 1 {
		t.Fatal("repeated restore")
	}
}
