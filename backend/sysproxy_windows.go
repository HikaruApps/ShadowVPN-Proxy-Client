//go:build windows

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const internetSettingsKey = `Software\Microsoft\Windows\CurrentVersion\Internet Settings`

var (
	wininet               = windows.NewLazySystemDLL("wininet.dll")
	procInternetSetOption = wininet.NewProc("InternetSetOptionW")
)

func proxyMarkerPath() (string, error) {
	directory, err := subscriptionCacheDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(filepath.Dir(directory), "system-proxy-restore.json"), nil
}

// notifyProxyChange tells WinINet users (browsers, most apps) to re-read the
// settings now instead of on their next start.
func notifyProxyChange() {
	const settingsChanged, refresh = 39, 37
	_, _, _ = procInternetSetOption.Call(0, settingsChanged, 0, 0)
	_, _, _ = procInternetSetOption.Call(0, refresh, 0, 0)
}

func readProxySettings(key registry.Key) (savedProxy, error) {
	var saved savedProxy
	if value, _, err := key.GetIntegerValue("ProxyEnable"); err == nil {
		saved.Enable = uint32(value)
	} else if !errors.Is(err, registry.ErrNotExist) {
		return saved, err
	}
	read := func(name string, value *string, present *bool) error {
		s, _, err := key.GetStringValue(name)
		if errors.Is(err, registry.ErrNotExist) {
			return nil
		}
		if err == nil {
			*value, *present = s, true
		}
		return err
	}
	err := errors.Join(read("ProxyServer", &saved.Server, &saved.HasServer), read("ProxyOverride", &saved.Override, &saved.HasOver), read("AutoConfigURL", &saved.AutoURL, &saved.HasAuto))
	return saved, err
}

type proxyRegistry struct {
	path   string
	notify func()
}

var winProxy = proxyRegistry{internetSettingsKey, notifyProxyChange}

func (store proxyRegistry) write(saved savedProxy, restoring bool) error {
	key, err := registry.OpenKey(registry.CURRENT_USER, store.path, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer key.Close()
	defer store.notify()
	setOrDelete := func(name, value string, present bool) error {
		if present {
			return key.SetStringValue(name, value)
		}
		err := key.DeleteValue(name)
		if errors.Is(err, registry.ErrNotExist) {
			return nil
		}
		return err
	}
	// The server value identifies ownership. Write it first on activation,
	// last on recovery so that another attempt can finish a partial restore.
	server := func() error { return setOrDelete("ProxyServer", saved.Server, saved.HasServer) }
	if !restoring {
		if err := server(); err != nil {
			return err
		}
	}
	if err := setOrDelete("ProxyOverride", saved.Override, saved.HasOver); err != nil {
		return err
	}
	if err := setOrDelete("AutoConfigURL", saved.AutoURL, saved.HasAuto); err != nil {
		return err
	}
	if err := key.SetDWordValue("ProxyEnable", saved.Enable); err != nil {
		return err
	}
	if restoring {
		return server()
	}
	return nil
}

func currentProxySettings() (savedProxy, error) { return winProxy.current() }

func (store proxyRegistry) current() (savedProxy, error) {
	key, err := registry.OpenKey(registry.CURRENT_USER, store.path, registry.QUERY_VALUE)
	if err != nil {
		return savedProxy{}, err
	}
	defer key.Close()
	return readProxySettings(key)
}

func enableSystemProxy(httpPort, socksPort int, lan bool) (func() error, error) {
	return winProxy.enable(appProxy(httpPort, socksPort, lan))
}

func (store proxyRegistry) enable(ours savedProxy) (func() error, error) {
	if err := store.restore(); err != nil {
		return nil, err
	}
	previous, err := store.current()
	if err != nil {
		return nil, err
	}
	marker, err := proxyMarkerPath()
	if err != nil {
		return nil, err
	}
	data, err := json.Marshal(proxySnapshot{Previous: previous, Applied: ours})
	if err != nil {
		return nil, err
	}
	sealed, err := protectCacheData(data)
	if err != nil {
		return nil, err
	}
	if err = atomicSave(marker, append([]byte("SVP1"), sealed...)); err != nil {
		return nil, err
	}
	// Abort if the user's settings changed while the backup was written.
	current, err := store.current()
	if err != nil || current != previous {
		_ = os.Remove(marker)
		return nil, errors.New("Настройки прокси Windows изменились во время подключения")
	}
	if err = store.write(ours, false); err != nil {
		return nil, errors.Join(err, store.restore())
	}
	return store.restore, nil
}

func restoreSystemProxy() error { return winProxy.restore() }

func (store proxyRegistry) restore() error {
	marker, err := proxyMarkerPath()
	if err != nil {
		return err
	}
	data, err := os.ReadFile(marker)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var snapshot proxySnapshot
	if bytes.HasPrefix(data, []byte("SVP1")) {
		plain, err := unprotectCacheData(data[4:])
		if err != nil {
			return err
		}
		if err = json.Unmarshal(plain, &snapshot); err != nil {
			return err
		}
	} else {
		// Markers written by versions before SVP1.
		if !bytes.Contains(data, []byte(`"enable"`)) {
			return errors.New("Повреждена резервная копия прокси")
		}
		if err = json.Unmarshal(data, &snapshot.Previous); err != nil {
			return err
		}
		snapshot.Applied = appProxy(localHTTPPort, localSocksPort, true)
		snapshot.Applied.Override = "localhost;127.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.2*;172.30.*;172.31.*;192.168.*;<local>"
	}
	current, err := store.current()
	if err != nil {
		return err
	}
	if restored := snapshot.restore(current); restored != current {
		if err = store.write(restored, true); err != nil {
			return err
		}
	}
	return os.Remove(marker)
}
