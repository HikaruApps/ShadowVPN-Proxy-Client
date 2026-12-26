package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"unicode/utf8"
)

// The settings vault keeps the UI's subscription list (the links are access
// keys) out of WebView localStorage: the renderer hands it to the core, which
// stores it sealed with DPAPI for the current Windows user.
const vaultLimit = 512 * 1024

var vaultMu sync.Mutex

var vaultPath = func() (string, error) {
	directory, err := subscriptionCacheDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(filepath.Dir(directory), "vault.bin"), nil
}

func loadVault() (string, error) {
	vaultMu.Lock()
	defer vaultMu.Unlock()
	path, err := vaultPath()
	if err != nil {
		return "", err
	}
	data, err := os.ReadFile(path)
	var plain string
	if err == nil {
		plain, err = decodeVault(data)
		if err == nil {
			return plain, nil
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	backup, readErr := os.ReadFile(path + ".bak")
	if readErr != nil {
		if errors.Is(err, os.ErrNotExist) && errors.Is(readErr, os.ErrNotExist) {
			return "", nil
		}
		return "", errors.Join(err, readErr)
	}
	plain, err = decodeVault(backup)
	if err != nil {
		return "", err
	}
	return plain, atomicSave(path, backup)
}

func decodeVault(data []byte) (string, error) {
	plain, err := unprotectCacheData(data)
	var values map[string]json.RawMessage
	if err != nil || !utf8.Valid(plain) || len(plain) > vaultLimit || json.Unmarshal(plain, &values) != nil || values == nil {
		return "", errors.New("settings vault is corrupted")
	}
	return string(plain), nil
}

func atomicSave(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".shadow-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(data)
	if err == nil {
		err = tmp.Sync()
	}
	if err = errors.Join(err, tmp.Close()); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

func saveVault(data string) error {
	if len(data) > vaultLimit || !utf8.ValidString(data) {
		return errors.New("Слишком большой объём настроек")
	}
	vaultMu.Lock()
	defer vaultMu.Unlock()
	path, err := vaultPath()
	if err != nil {
		return err
	}
	if data == "" {
		for _, file := range []string{path + ".bak", path} {
			if err = os.Remove(file); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
		}
		return nil
	}
	sealed, err := protectCacheData([]byte(data))
	if err != nil {
		return err
	}
	if _, err = decodeVault(sealed); err != nil {
		return err
	}
	// Mirror the latest state so deleting a subscription also removes it
	// from the recovery copy.
	if err = atomicSave(path, sealed); err != nil {
		return err
	}
	return atomicSave(path+".bak", sealed)
}

func (w *worker) handleVault(r request) {
	if r.Method == "vaultLoad" {
		data, err := loadVault()
		if err != nil {
			w.logf("settings vault read failed: %v", err)
			w.send(map[string]any{"id": r.ID, "ok": false, "error": "Не удалось прочитать сохранённые подписки"})
			return
		}
		w.send(map[string]any{"id": r.ID, "ok": true, "result": map[string]any{"data": data}})
		return
	}
	if err := saveVault(r.Data); err != nil {
		w.logf("settings vault write failed: %v", err)
		w.send(map[string]any{"id": r.ID, "ok": false, "error": "Не удалось сохранить подписки"})
		return
	}
	w.send(map[string]any{"id": r.ID, "ok": true, "result": map[string]any{}})
}
