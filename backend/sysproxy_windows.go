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

func writeProxySettings(saved savedProxy) error {
	key, err := registry.OpenKey(registry.CURRENT_USER, internetSettingsKey, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer key.Close()
	var errs []error
	setOrDelete := func(name, value string, present bool) {
		if present {
			errs = append(errs, key.SetStringValue(name, value))
		} else if err := key.DeleteValue(name); err != nil && !errors.Is(err, registry.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	setOrDelete("ProxyServer", saved.Server, saved.HasServer)
	if err := errors.Join(errs...); err != nil {
		return err
	}
	setOrDelete("ProxyOverride", saved.Override, saved.HasOver)
	setOrDelete("AutoConfigURL", saved.AutoURL, saved.HasAuto)
	errs = append(errs, key.SetDWordValue("ProxyEnable", saved.Enable))
	notifyProxyChange()
	return errors.Join(errs...)
}

func currentProxySettings() (savedProxy, error) {
	key, err := registry.OpenKey(registry.CURRENT_USER, internetSettingsKey, registry.QUERY_VALUE)
	if err != nil {
		return savedProxy{}, err
	}
	defer key.Close()
	return readProxySettings(key)
}

func enableSystemProxy(httpPort, socksPort int, lan bool) (func() error, error) {
	if err := restoreSystemProxy(); err != nil {
		return nil, err
	}
	previous, err := currentProxySettings()
	if err != nil {
		return nil, err
	}
	marker, err := proxyMarkerPath()
	if err != nil {
		return nil, err
	}
	ours := appProxy(httpPort, socksPort, lan)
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
	current, err := currentProxySettings()
	if err != nil || current != previous {
		_ = os.Remove(marker)
		return nil, errors.New("Настройки прокси Windows изменились во время подключения")
	}
	if err = writeProxySettings(ours); err != nil {
		return nil, errors.Join(err, restoreSystemProxy())
	}
	return restoreSystemProxy, nil
}

func restoreSystemProxy() error {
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
	current, err := currentProxySettings()
	if err != nil {
		return err
	}
	if restored := snapshot.restore(current); restored != current {
		if err = writeProxySettings(restored); err != nil {
			return err
		}
	}
	return os.Remove(marker)
}
