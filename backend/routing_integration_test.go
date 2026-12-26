package main

import (
	"bytes"
	"encoding/json"
	"testing"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/routing"
	routes "github.com/xtls/xray-core/features/routing/session"
)

// Exercise Xray's actual rule order without creating a TUN or making network requests.
func TestSplitRouteDecisions(t *testing.T) {
	profile, err := parseURI(sample)
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"proxy_only", "bypass"} {
		for _, auto := range []bool{false, true} {
			opts, err := newRoutingOptions(mode, []string{"192.0.2.1/24", "2001:db8::1", "domain:included.test"}, "", "")
			if err != nil {
				t.Fatal(err)
			}
			opts.Proxy = true
			var data []byte
			proxy := "proxy"
			if auto {
				data, err = makeAutoConfigWithRoutingOptions([]Profile{profile}, "cloudflare", nil, false, "auto", opts)
				proxy = "auto-" + profile.ID
			} else {
				data, err = makeConfigWithRoutingOptions(profile, "cloudflare", nil, false, "auto", opts)
			}
			if err != nil {
				t.Fatal(err)
			}
			var cfg map[string]any
			if err = json.Unmarshal(data, &cfg); err != nil {
				t.Fatal(err)
			}
			delete(cfg, "inbounds")
			cfg["dns"] = map[string]any{"hosts": map[string]string{"full:via-ip.test": "192.0.2.8"}}
			data, err = json.Marshal(cfg)
			if err != nil {
				t.Fatal(err)
			}
			parsed, err := core.LoadConfig("json", bytes.NewReader(data))
			if err != nil {
				t.Fatal(err)
			}
			instance, err := core.New(parsed)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { instance.Close() })
			router := instance.GetFeature(routing.RouterType()).(routing.Router)
			selected, rest := proxy, "direct"
			if mode == "bypass" {
				selected, rest = "direct", proxy
			}
			for _, tc := range []struct{ in, host, want string }{
				{"http-in", "via-ip.test", selected}, {"http-in", "www.included.test", selected},
				{"socks-in", "192.0.2.100", selected}, {"socks-in", "2001:db8::1", selected},
				{"socks-in", "198.51.100.1", rest}, {probeInboundTag, "192.0.2.1", proxy},
			} {
				ctx := &routes.Context{Inbound: &session.Inbound{Tag: tc.in}, Outbound: &session.Outbound{Target: xnet.TCPDestination(xnet.ParseAddress(tc.host), 443)}}
				route, err := router.PickRoute(ctx)
				got := "proxy" // Xray defaults to the first outbound if no rule matches.
				if err == nil {
					got = route.GetOutboundTag()
				} else if auto || mode != "bypass" && tc.in != probeInboundTag {
					t.Fatal(err)
				}
				if got != tc.want {
					t.Errorf("%s auto=%t %s %s got %s want %s", mode, auto, tc.in, tc.host, got, tc.want)
				}
			}
		}
	}
}
