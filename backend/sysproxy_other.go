//go:build !windows

package main

import "errors"

func enableSystemProxy(int, int, bool) (func() error, error) {
	return nil, errors.New("system proxy requires Windows")
}

func restoreSystemProxy() error { return nil }
