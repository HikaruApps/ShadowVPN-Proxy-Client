package main

import (
	"bytes"
	"encoding/json"
	"net"
	"sync/atomic"
	"testing"

	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/dns"
	"golang.org/x/net/dns/dnsmessage"
)

// Serve distinct answers from isolated UDP sockets. An empty answer exercises
// serial fallback without sending packets to a public resolver.
func loopbackDNS(t *testing.T, answer byte) (int, *atomic.Int32) {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	t.Cleanup(func() { conn.Close(); <-done })
	count := new(atomic.Int32)
	go func() {
		defer close(done)
		buf := make([]byte, 2048)
		for {
			n, peer, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			var msg dnsmessage.Message
			if msg.Unpack(buf[:n]) != nil || len(msg.Questions) != 1 {
				continue
			}
			count.Add(1)
			msg.Header.Response = true
			msg.Header.RecursionAvailable = true
			if answer != 0 {
				msg.Answers = []dnsmessage.Resource{{
					Header: dnsmessage.ResourceHeader{Name: msg.Questions[0].Name, Class: dnsmessage.ClassINET, TTL: 60},
					Body:   &dnsmessage.AResource{A: [4]byte{192, 0, 2, answer}},
				}}
			}
			data, err := msg.Pack()
			if err != nil {
				t.Error(err)
				return
			}
			if _, err = conn.WriteToUDP(data, peer); err != nil {
				return
			}
		}
	}()
	return conn.LocalAddr().(*net.UDPAddr).Port, count
}

func TestResolverIsolationFallbackAndCache(t *testing.T) {
	for _, mode := range []string{"proxy_only", "bypass"} {
		t.Run(mode, func(t *testing.T) {
			r, err := newRoutingOptions(mode, []string{"example.org"}, "", "")
			if err != nil {
				t.Fatal(err)
			}
			r.Proxy = true
			if err = r.configureNetwork(networkOptions{DirectDNS: "192.0.2.1", BackupDoH: "https://backup.test"}, false); err != nil {
				t.Fatal(err)
			}
			cfg := runtimeConfigWithRouting([]any{map[string]any{"tag": "proxy", "protocol": "freedom"}}, dnsPreset{DoHURL: "https://primary.test"}, "auto", r)
			delete(cfg, "inbounds")
			servers := cfg["dns"].(map[string]any)["servers"].([]any)
			var counts []*atomic.Int32
			for i, v := range []byte{0, 2, 3} {
				port, count := loopbackDNS(t, v)
				server := servers[i].(map[string]any)
				server["address"], server["port"], server["timeoutMs"] = "127.0.0.1", port, 500
				counts = append(counts, count)
			}
			payload, err := json.Marshal(cfg)
			if err != nil {
				t.Fatal(err)
			}
			conf, err := core.LoadConfig("json", bytes.NewReader(payload))
			if err != nil {
				t.Fatal(err)
			}
			instance, err := core.New(conf)
			if err != nil {
				t.Fatal(err)
			}
			defer instance.Close()
			if err = instance.Start(); err != nil {
				t.Fatal(err)
			}
			client := instance.GetFeature(dns.ClientType()).(dns.Client)
			direct, vpn := "inside.example.org", "outside.test"
			if mode == "proxy_only" {
				direct, vpn = vpn, direct
			}
			lookup := func(name, expected string) {
				t.Helper()
				ips, _, err := client.LookupIP(name, dns.IPOption{IPv4Enable: true})
				if err != nil || len(ips) != 1 || ips[0].String() != expected {
					t.Fatalf("%s: %v, %v", name, ips, err)
				}
			}
			lookup(direct, "192.0.2.3")
			lookup(direct, "192.0.2.3")
			if counts[0].Load() != 0 || counts[1].Load() != 0 || counts[2].Load() != 1 {
				t.Fatal("direct query leaked or bypassed cache")
			}
			lookup(vpn, "192.0.2.2")
			if counts[0].Load() == 0 || counts[1].Load() != 1 || counts[2].Load() != 1 {
				t.Fatal("unexpected fallback across split")
			}
		})
	}
}
