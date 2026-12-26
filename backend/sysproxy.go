package main

import (
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
)

// localProxyPortsFree fails early when another client (v2rayN and others use
// the same defaults) already listens on the system-proxy ports.
func localProxyPortsFree() error {
	for _, port := range []int{localSocksPort, localHTTPPort} {
		listener, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
		if err != nil {
			return fmt.Errorf("Порт 127.0.0.1:%d занят другой программой. Закройте другой VPN-клиент или выберите режим TUN", port)
		}
		_ = listener.Close()
	}
	socket, err := net.ListenPacket("udp", net.JoinHostPort("127.0.0.1", strconv.Itoa(localSocksPort)))
	if err != nil {
		return fmt.Errorf("Порт UDP %d занят другой программой", localSocksPort)
	}
	return socket.Close()
}

// savedProxy is the user's own proxy setup, written to disk before the core
// changes it so a crashed core can still put it back on the next start.
type savedProxy struct {
	Enable    uint32 `json:"enable"`
	Server    string `json:"server"`
	Override  string `json:"override"`
	AutoURL   string `json:"autoUrl"`
	HasServer bool   `json:"hasServer"`
	HasOver   bool   `json:"hasOverride"`
	HasAuto   bool   `json:"hasAutoUrl"`
}

var errProxyChanged = errors.New("Системный прокси изменён вне ShadowVPN. Проверьте настройки Windows")

func (w *worker) checkProxyOwnership() error {
	if w.proxyRestore == nil {
		return nil
	}
	current, err := currentProxySettings()
	if err != nil {
		return err
	}
	if w.lastConnect == nil || current != appProxy(localHTTPPort, localSocksPort, w.lastConnect.Network.LAN) {
		return errProxyChanged
	}
	return nil
}

type proxySnapshot struct{ Previous, Applied savedProxy }

func appProxy(httpPort, socksPort int, lan bool) savedProxy {
	// Keep LAN IPs in Xray's routing table. WinINet wildcards can also
	// match public hostnames and cannot express IPv6 subnet boundaries.
	exceptions := []string{"localhost", "127.0.0.1", "[::1]"}
	if lan {
		exceptions = append(exceptions, "<local>")
	}
	return savedProxy{Enable: 1, Server: fmt.Sprintf("http=127.0.0.1:%d;https=127.0.0.1:%d;socks=127.0.0.1:%d", httpPort, httpPort, socksPort), HasServer: true, Override: strings.Join(exceptions, ";"), HasOver: true}
}

func (s proxySnapshot) restore(current savedProxy) savedProxy {
	// A replacement proxy server belongs to another client. Never undo it.
	if current.Server != s.Applied.Server || current.HasServer != s.Applied.HasServer {
		return current
	}
	if current.Enable == s.Applied.Enable {
		current.Enable = s.Previous.Enable
	}
	current.Server, current.HasServer = s.Previous.Server, s.Previous.HasServer
	if current.Override == s.Applied.Override && current.HasOver == s.Applied.HasOver {
		current.Override, current.HasOver = s.Previous.Override, s.Previous.HasOver
	}
	if current.AutoURL == s.Applied.AutoURL && current.HasAuto == s.Applied.HasAuto {
		current.AutoURL, current.HasAuto = s.Previous.AutoURL, s.Previous.HasAuto
	}
	return current
}
