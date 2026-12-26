//go:build windows && (amd64 || arm64)

package main

import (
	"fmt"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/xtls/xray-core/proxy/tun"
	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wintun"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

// Only run on a disposable Windows test host. Install two documentation
// host routes, never change the default gateways or select a DNS resolver.
func TestIsolatedWintunAndWFP(t *testing.T) {
	if os.Getenv("SHADOWVPN_TEST_ADAPTER") != "1" {
		t.Skip("requires disposable Windows runner")
	}
	if err := checkPlatform(); err != nil {
		t.Fatal(err)
	}
	name := fmt.Sprintf("ShadowVPN Test %d", os.Getpid())
	targets := []string{"192.0.2.9/32", "2001:db8:2::9/128"}
	device, err := tun.NewTun(&tun.Config{Name: name, Desc: "ShadowVPN Test", MTU: 1500,
		Gateway: []string{"192.0.2.1/30", "2001:db8:1::1/126"}, AutoSystemRoutingTable: targets})
	if err != nil {
		t.Fatal(err)
	}
	defer device.Close()
	if err = device.Start(); err != nil {
		t.Fatal(err)
	}
	adapter, err := wintun.OpenAdapter(name)
	if err != nil {
		t.Fatal(err)
	}
	id := adapter.LUID()
	if err = adapter.Close(); err != nil {
		t.Fatal(err)
	}
	if v4, v6, err := tunnelRoutes(id); err != nil || v4 || v6 {
		t.Fatalf("unexpected default route %v %v %v", v4, v6, err)
	}
	for _, prefix := range targets {
		dest := netip.MustParsePrefix(prefix).Addr()
		deadline := time.Now().Add(5 * time.Second)
		for {
			err = checkBestRoute(id, dest)
			if err == nil {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal(err)
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
	t.Run("WFP transaction", func(t *testing.T) { checkFilterTransaction(t, id) })
	if err = device.Close(); err != nil {
		t.Fatal(err)
	}
	table, err := winipcfg.GetIPForwardTable2(windows.AF_UNSPEC)
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range table {
		if uint64(row.InterfaceLUID) != id {
			continue
		}
		for _, prefix := range targets {
			if row.DestinationPrefix.Prefix() == netip.MustParsePrefix(prefix) {
				t.Errorf("route remains after close: %s", prefix)
			}
		}
	}
}

// Validate the production filters with Windows, but abort the transaction
// before any policy takes effect on the runner.
func checkFilterTransaction(t *testing.T, id uint64) {
	t.Helper()
	engine, err := openWFPEngine()
	if err != nil {
		t.Fatal(err)
	}
	defer closeWFPEngine(engine)
	if err = wfpCall("FwpmTransactionBegin0", procTransactionBegin, engine, 0); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := wfpCall("FwpmTransactionAbort0", procTransactionAbort, engine); err != nil {
			t.Error(err)
		}
	}()
	provider, layer, err := registerWFPObjects(engine)
	if err != nil {
		t.Fatal(err)
	}
	if err = installWFPFilters(engine, provider, layer, id, []proxyEndpoint{{Address: "192.0.2.9", Port: 443}, {Address: "2001:db8:2::9", Port: 443}}); err != nil {
		t.Fatal(err)
	}
}
