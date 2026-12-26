//go:build windows

package main

import (
	"bytes"
	"fmt"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/windows/registry"
)

// Real registry + DPAPI, isolated from the user's Internet Settings and cache.
func TestWinINETRecovery(t *testing.T) {
	path := fmt.Sprintf(`Software\ShadowVPN-test-%d-%d`, os.Getpid(), time.Now().UnixNano())
	key, exists, err := registry.CreateKey(registry.CURRENT_USER, path, registry.ALL_ACCESS)
	if err != nil || exists {
		t.Fatal("cannot create isolated settings", err)
	}
	defer registry.DeleteKey(registry.CURRENT_USER, path)
	defer key.Close()
	prev := subscriptionCacheDir
	dir := t.TempDir()
	subscriptionCacheDir = func() (string, error) { return dir + string(os.PathSeparator) + "subscriptions", nil }
	defer func() { subscriptionCacheDir = prev }()
	store := proxyRegistry{path, func() {}}
	initial := savedProxy{HasServer: true, Server: "original.example:3128", HasAuto: true, AutoURL: "https://example.org/original.pac"}
	if err := store.write(initial, false); err != nil {
		t.Fatal(err)
	}
	ours := appProxy(localHTTPPort, localSocksPort, true)
	check := func(expected savedProxy) {
		t.Helper()
		if got, err := store.current(); err != nil || got != expected {
			t.Fatalf("got %+v, expected %+v, err=%v", got, expected, err)
		}
	}
	for _, changed := range []string{"", "ProxyOverride", "ProxyServer"} {
		restore, err := store.enable(ours)
		if err != nil {
			t.Fatal(err)
		}
		check(ours)
		marker, _ := proxyMarkerPath()
		data, err := os.ReadFile(marker)
		if err != nil || !bytes.HasPrefix(data, []byte("SVP1")) || bytes.Contains(data, []byte(initial.AutoURL)) {
			t.Fatal("missing or unsealed backup", err)
		}
		expected := initial
		if changed != "" {
			if err = key.SetStringValue(changed, "external.example"); err != nil {
				t.Fatal(err)
			}
			if changed == "ProxyOverride" {
				expected.Override = "external.example"
				expected.HasOver = true
			} else {
				expected = ours
				expected.Server = "external.example"
			}
			// Simulate a crash by discarding the session's restore callback.
			restore = store.restore
		}
		if err = restore(); err != nil {
			t.Fatal(err)
		}
		check(expected)
		if err = store.restore(); err != nil {
			t.Fatal(err)
		}
		check(expected)
		if err = store.write(initial, false); err != nil {
			t.Fatal(err)
		}
	}
}
