//go:build windows

package main

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wintun"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

const (
	tunnelAdapterName           = "ShadowVPN"
	legacyKillSwitchAdapterName = "ShadowVPN Kill Switch"
)

type killSwitchGuard struct {
	engine      uintptr
	providerKey windows.GUID
	sublayerKey windows.GUID
	mu          sync.Mutex
	endpoints   map[proxyEndpoint]struct{}
	tunnels     map[uint64]struct{}
}

// A named kernel object lives until its last handle closes. Using existence
// rather than thread ownership keeps this independent of Go's scheduler.
func claimNetwork(ctx context.Context) (func(), error) {
	return claimWorker(ctx, `Global\HikaruApps.ShadowVPN.Network`)
}

func claimWorker(ctx context.Context, name string) (func(), error) {
	ctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	key, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return nil, err
	}
	for {
		h, err := windows.CreateMutex(nil, false, key)
		if err == nil {
			return func() { windows.CloseHandle(h) }, nil
		}
		if !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
			return nil, err
		}
		if h != 0 {
			windows.CloseHandle(h)
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
}

func checkPlatform() error {
	if !windows.GetCurrentProcessToken().IsElevated() {
		return errors.New("Для TUN запустите приложение от имени администратора через start-tun.cmd")
	}
	exe, e := os.Executable()
	if e != nil {
		return e
	}
	if _, e = os.Stat(filepath.Join(filepath.Dir(exe), "wintun.dll")); e != nil {
		return errors.New("Рядом с shadowvpn-core.exe отсутствует wintun.dll. Запустите build-windows.ps1")
	}
	return nil
}

func physicalOutboundInterface() (string, error) {
	routes, err := winipcfg.GetIPForwardTable2(windows.AF_UNSPEC)
	if err != nil {
		return "", err
	}
	bestMetric := ^uint32(0)
	bestName := ""

	for i := range routes {
		route := &routes[i]
		if route.DestinationPrefix.PrefixLength != 0 {
			continue
		}
		ifRow, err := route.InterfaceLUID.Interface()
		if err != nil || ifRow.OperStatus != winipcfg.IfOperStatusUp {
			continue
		}
		name := ifRow.Alias()
		if name == "" || strings.HasPrefix(strings.ToLower(name), "shadowvpn") || ifRow.Type == windows.IF_TYPE_SOFTWARE_LOOPBACK || ifRow.Type == windows.IF_TYPE_TUNNEL {
			continue
		}
		ipInterface, err := route.InterfaceLUID.IPInterface(route.DestinationPrefix.RawPrefix.Family)
		if err != nil {
			continue
		}
		metric := route.Metric + ipInterface.Metric
		if metric < bestMetric {
			bestMetric, bestName = metric, name
		}
	}
	if bestName == "" {
		return "", errors.New("physical default route not found")
	}
	return bestName, nil
}

func tunnelInterfaceLUID() (uint64, error) {
	deadline := time.Now().Add(5 * time.Second)
	var lastErr error
	for {
		adapter, err := wintun.OpenAdapter(tunnelAdapterName)
		if err == nil {
			luid := adapter.LUID()
			closeErr := adapter.Close()
			if closeErr != nil {
				return 0, closeErr
			}
			return luid, nil
		}
		lastErr = err
		if time.Now().After(deadline) {
			return 0, lastErr
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func startKillSwitchGuard(endpoints []proxyEndpoint) (*killSwitchGuard, error) {
	luid, err := tunnelInterfaceLUID()
	if err != nil {
		return nil, err
	}
	session, err := enableWFPKillSwitch(luid, endpoints)
	if err != nil {
		return nil, err
	}
	allowed := make(map[proxyEndpoint]struct{}, len(endpoints))
	for _, endpoint := range endpoints {
		allowed[endpoint] = struct{}{}
	}
	return &killSwitchGuard{
		engine: session.engine, providerKey: session.providerKey,
		sublayerKey: session.sublayerKey, endpoints: allowed,
		tunnels: map[uint64]struct{}{luid: {}},
	}, nil
}

func (guard *killSwitchGuard) AllowEndpoint(endpoint proxyEndpoint) error {
	if guard == nil || guard.engine == 0 {
		return nil
	}
	guard.mu.Lock()
	defer guard.mu.Unlock()
	if _, exists := guard.endpoints[endpoint]; exists {
		return nil
	}
	if err := installWFPEndpointFilters(guard.engine, guard.providerKey, guard.sublayerKey, []proxyEndpoint{endpoint}, len(guard.endpoints)); err != nil {
		return err
	}
	guard.endpoints[endpoint] = struct{}{}
	return nil
}

func (guard *killSwitchGuard) AllowTunnel(luid uint64) error {
	if guard == nil || guard.engine == 0 {
		return nil
	}
	guard.mu.Lock()
	defer guard.mu.Unlock()
	if _, exists := guard.tunnels[luid]; exists {
		return nil
	}
	if err := installWFPTunnelFilters(guard.engine, guard.providerKey, guard.sublayerKey, luid); err != nil {
		return err
	}
	guard.tunnels[luid] = struct{}{}
	return nil
}

func (guard *killSwitchGuard) Close() error {
	if guard == nil || guard.engine == 0 {
		return nil
	}
	err := closeWFPEngine(guard.engine)
	guard.engine = 0
	return err
}

func interfaceDialer(interfaceName string, timeout time.Duration) (*net.Dialer, error) {
	dialer := &net.Dialer{Timeout: timeout}
	if interfaceName == "" {
		return dialer, nil
	}
	physicalInterface, err := net.InterfaceByName(interfaceName)
	if err != nil {
		return nil, err
	}
	dialer.Control = func(_, address string, raw syscall.RawConn) error {
		var socketErr error
		controlErr := raw.Control(func(fd uintptr) {
			host, _, splitErr := net.SplitHostPort(address)
			if splitErr != nil {
				socketErr = splitErr
				return
			}
			if ip := net.ParseIP(host); ip != nil && ip.To4() != nil {
				var bytes [4]byte
				binary.BigEndian.PutUint32(bytes[:], uint32(physicalInterface.Index))
				index := *(*uint32)(unsafe.Pointer(&bytes[0]))
				socketErr = syscall.SetsockoptInt(syscall.Handle(fd), syscall.IPPROTO_IP, 31, int(index))
			} else {
				socketErr = syscall.SetsockoptInt(syscall.Handle(fd), syscall.IPPROTO_IPV6, 31, physicalInterface.Index)
			}
		})
		return errors.Join(controlErr, socketErr)
	}
	return dialer, nil
}

// cleanupStaleNetworkState runs once when the core starts. At that point this
// process owns no adapter, so any "ShadowVPN" adapter is left over from a core
// that crashed or was killed while connected. Its split default routes
// (0.0.0.0/1, 128.0.0.0/1, ::/1, 8000::/1) and DNS would black-hole all
// traffic, including the subscription download, until a reboot. Version 0.8
// also used a second Wintun adapter as a route guard; it is flushed the same
// way. Current WFP sessions are dynamic and die with their process.
func cleanupStaleNetworkState(logf func(string, ...any)) error {
	// A core that died in the system-proxy mode left the proxy pointing at a
	// port nobody listens on, which looks like "no internet" in every browser.
	result := restoreSystemProxy()
	for _, name := range []string{tunnelAdapterName, legacyKillSwitchAdapterName} {
		adapter, err := wintun.OpenAdapter(name)
		if err != nil {
			continue
		}
		logf("stale adapter found name=%q; flushing its routes, addresses and DNS", name)
		luid := winipcfg.LUID(adapter.LUID())
		result = errors.Join(result,
			luid.FlushRoutes(windows.AF_INET),
			luid.FlushRoutes(windows.AF_INET6),
			luid.FlushIPAddresses(windows.AF_INET),
			luid.FlushIPAddresses(windows.AF_INET6),
			luid.FlushDNS(windows.AF_INET),
			luid.FlushDNS(windows.AF_INET6),
			adapter.Close(),
		)
	}
	return result
}

func activeTunnelID() uint64 {
	adapter, err := wintun.OpenAdapter(tunnelAdapterName)
	if err != nil {
		return 0
	}
	defer adapter.Close()
	return adapter.LUID()
}

func tunnelRoutes(id uint64) (bool, bool, error) {
	rows, err := winipcfg.GetIPForwardTable2(windows.AF_UNSPEC)
	if err != nil {
		return false, false, err
	}
	var v4, v6 bool
	for _, row := range rows {
		if uint64(row.InterfaceLUID) != id || row.DestinationPrefix.PrefixLength != 0 {
			continue
		}
		switch row.DestinationPrefix.RawPrefix.Family {
		case windows.AF_INET:
			v4 = true
		case windows.AF_INET6:
			v6 = true
		}
	}
	return v4, v6, nil
}

func verifyTunnelClosed(id uint64) error {
	for i := 0; i < 6; i++ {
		v4, v6, err := tunnelRoutes(id)
		if err != nil {
			return err
		}
		if !v4 && !v6 {
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return errors.New("На отключённом интерфейсе ShadowVPN остались маршруты")
}

// Query the OS route decision without opening a socket or sending packets.
// A default route can exist but lose to a competing VPN or a lower metric.
var getBestInterfaceEx = windows.NewLazySystemDLL("iphlpapi.dll").NewProc("GetBestInterfaceEx")

func checkBestRoute(id uint64, addr netip.Addr) error {
	var dest winipcfg.RawSockaddrInet
	if err := dest.SetAddr(addr); err != nil {
		return err
	}
	var index uint32
	code, _, _ := getBestInterfaceEx.Call(uintptr(unsafe.Pointer(&dest)), uintptr(unsafe.Pointer(&index)))
	if code != 0 {
		return errors.New("Не удалось проверить приоритет маршрутов Windows")
	}
	row, err := winipcfg.LUID(id).Interface()
	if err != nil || row.InterfaceIndex != index {
		return errors.New("Windows направляет трафик к " + addr.String() + " мимо ShadowVPN. Проверьте другие VPN и маршруты")
	}
	return nil
}

func (w *worker) auditNetwork() (string, error) {
	if w.instance == nil || w.lastConnect == nil {
		return "", errors.New("Подключитесь для проверки")
	}
	r := w.lastConnect
	if r.ConnectionMode == "proxy" {
		current, err := currentProxySettings()
		if err != nil || current != appProxy(localHTTPPort, localSocksPort, r.Network.LAN) {
			return "", errors.New("Системный прокси изменён вне ShadowVPN")
		}
		return "Прокси Windows настроен. Приложения могут выполнять собственные DNS-запросы.", nil
	}
	id := activeTunnelID()
	if id == 0 {
		return "", errors.New("Не найден интерфейс ShadowVPN")
	}
	v4, v6, err := tunnelRoutes(id)
	if err != nil || !v4 || !v6 {
		return "", errors.New("Проверьте маршруты IPv4 и IPv6 на интерфейсе ShadowVPN")
	}
	for _, address := range []string{"1.1.1.1", "2606:4700:4700::1111"} {
		if err := checkBestRoute(id, netip.MustParseAddr(address)); err != nil {
			return "", err
		}
	}
	actual, err := winipcfg.LUID(id).DNS()
	if err != nil || len(actual) == 0 {
		return "", errors.New("Не удалось проверить DNS адаптера")
	}
	_, preset, err := selectedDNSWithDoH(r.DNS, r.DNSServers, r.DNSDoH)
	if err != nil {
		return "", err
	}
	for _, addr := range actual {
		if err := checkBestRoute(id, addr); err != nil {
			return "", err
		}
		ok := false
		for _, expected := range preset.Servers {
			if addr.String() == expected {
				ok = true
				break
			}
		}
		if !ok {
			return "", errors.New("DNS адаптера отличается от выбранного. Возможна утечка DNS")
		}
	}
	return "Windows выбрала TUN для тестовых адресов IPv4 и IPv6 и DNS адаптера. Настройки DNS совпадают.", nil
}
