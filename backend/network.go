package main

import (
	"errors"
	"net/netip"
	"strings"

	"github.com/xtls/xray-core/common"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/routing"
	routes "github.com/xtls/xray-core/features/routing/session"
)

type networkOptions struct {
	LAN        bool   `json:"lan"`
	PreferIPv6 bool   `json:"preferIPv6"`
	Debug      bool   `json:"debug"`
	BackupDoH  string `json:"backupDoh"`
	DirectDNS  string `json:"directDns"`
}

var lanNetworks = []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "fc00::/7", "fe80::/10"}

func (r *routingOptions) configureNetwork(n networkOptions, kill bool) error {
	if kill && n.LAN {
		return errors.New("Для Kill Switch отключите прямой доступ к локальной сети")
	}
	if n.LAN && r.Mode == "proxy_only" {
		for _, ip := range r.IPRules {
			p, err := netip.ParsePrefix(ip)
			if err != nil {
				addr, err := netip.ParseAddr(ip)
				if err != nil {
					continue
				}
				p = netip.PrefixFrom(addr, addr.BitLen())
			}
			for _, cidr := range lanNetworks {
				if p.Overlaps(netip.MustParsePrefix(cidr)) {
					return errors.New("Правило " + ip + " пересекается с исключением локальной сети")
				}
			}
		}
	}
	if n.BackupDoH != "" {
		normalized, err := validatedDoHURL(n.BackupDoH)
		if err != nil {
			return errors.New("Проверьте HTTPS-адрес резервного DNS")
		}
		n.BackupDoH = normalized
	}
	if n.DirectDNS != "" {
		if r.Mode == "full" || len(r.DirectDomains) == 0 || len(r.Processes)+len(r.IPRules) > 0 {
			return errors.New("Раздельный DNS требует выборочной маршрутизации только по доменам")
		}
		ips, err := validatedCustomDNS([]string{n.DirectDNS})
		if err != nil {
			return err
		}
		n.DirectDNS = ips[0]
	}
	r.Network = n
	r.Managed = true
	return nil
}

// Keep resolver selection independent from the traffic catch-all. A named
// domain must never fall back to a resolver on the other side of a split.
func resolverConfig(dns dnsPreset, r routingOptions) map[string]any {
	servers := dns.Servers
	if dns.DoHURL != "" {
		servers = []string{dns.DoHURL}
	}
	if v := r.Network.BackupDoH; v != "" && v != dns.DoHURL {
		servers = append(servers, v)
	}
	var list []any
	add := func(address, tag string, match bool) {
		entry := map[string]any{"address": address, "tag": tag, "timeoutMs": 3000}
		if match {
			entry["domains"] = r.DirectDomains
			entry["skipFallback"] = true
		}
		list = append(list, entry)
	}
	split := r.Network.DirectDNS != ""
	for _, server := range servers {
		add(server, "vpn-dns", split && r.Mode == "proxy_only")
	}
	if split {
		add(r.Network.DirectDNS, "direct-dns", r.Mode == "bypass")
	}
	return map[string]any{"servers": list, "queryStrategy": "UseIP", "disableCache": false, "serveStale": false, "disableFallbackIfMatch": split}
}

func networkRules(dns dnsPreset, r routingOptions, auto bool) []any {
	var rules []any
	if r.Managed {
		vpn := map[string]any{"type": "field", "inboundTag": []string{"vpn-dns"}, "ruleTag": "DNS через VPN"}
		if auto {
			vpn["balancerTag"] = "shadow-auto"
		} else {
			vpn["outboundTag"] = "proxy"
		}
		rules = append(rules, vpn)
		if r.Network.DirectDNS != "" {
			rules = append(rules, map[string]any{"type": "field", "inboundTag": []string{"direct-dns"}, "outboundTag": "direct", "ruleTag": "Прямой DNS"})
		}
	}
	if (r.Managed || dns.DoHURL != "") && !r.Proxy {
		rules = append(rules, map[string]any{"type": "field", "inboundTag": []string{"tun-in"}, "network": "tcp,udp", "port": "53", "outboundTag": "dns-out", "ruleTag": "DNS туннеля"})
	}
	if r.Network.LAN {
		rules = append(rules, map[string]any{"type": "field", "inboundTag": r.inboundTags(), "ip": lanNetworks, "outboundTag": "direct", "ruleTag": "Локальная сеть"})
	}
	return rules
}

func (w *worker) checkRoute(raw string) (map[string]any, error) {
	if w.instance == nil || w.lastConnect == nil {
		return nil, errors.New("Подключитесь для проверки действующих правил")
	}
	host := strings.TrimSpace(raw)
	if len(host) > 253 || host == "" {
		return nil, errors.New("Введите домен или IP-адрес")
	}
	if ip, err := netip.ParseAddr(host); err == nil && ip.Zone() == "" {
		host = ip.Unmap().String()
	} else {
		host, err = asciiRoutingDomain(host)
		if err != nil || strings.ContainsAny(host, "/:* %@?#") || !strings.Contains(host, ".") {
			return nil, errors.New("Введите домен без пути или IP-адрес")
		}
	}
	inbound := "tun-in"
	if w.lastConnect.ConnectionMode == "proxy" {
		inbound = "http-in"
	}
	router := w.instance.GetFeature(routing.RouterType()).(routing.Router)
	result, err := router.PickRoute(&routes.Context{Inbound: &session.Inbound{Tag: inbound}, Outbound: &session.Outbound{Target: xnet.TCPDestination(xnet.ParseAddress(host), 443)}})
	tag, label := "proxy", "Основной маршрут"
	if err == nil {
		tag = result.GetOutboundTag()
		if result.GetRuleTag() != "" {
			label = result.GetRuleTag()
		}
	} else if !errors.Is(err, common.ErrNoClue) {
		return nil, errors.New("Не удалось определить маршрут")
	}
	name := ""
	if tag != "direct" {
		name = w.currentActiveProfile().Name
		for _, profile := range w.profiles {
			if tag == "auto-"+profile.ID {
				name = profile.Name
				break
			}
		}
	}
	return map[string]any{"direct": tag == "direct", "rule": label, "server": name, "mode": connectionModeName(w.lastConnect.ConnectionMode)}, nil
}
