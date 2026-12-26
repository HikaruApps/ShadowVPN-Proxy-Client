package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/xtls/xray-core/core"
)

const primaryCheckURL = "https://www.gstatic.com/generate_204"
const backupCheckURL = "https://cp.cloudflare.com/generate_204"

// Always use the same Xray transport, including for the fallback. A captive
// portal's 200 response or redirect is not a successful connectivity test.
func checkConnectivity(parent context.Context, transport http.RoundTripper, budget time.Duration) (bool, error) {
	ctx, cancel := context.WithTimeout(parent, budget)
	defer cancel()
	deadline, _ := ctx.Deadline()
	client := http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	var failures error
	for i, url := range []string{primaryCheckURL, backupCheckURL} {
		if ctx.Err() != nil {
			return false, ctx.Err()
		}
		remaining := time.Until(deadline)
		if i == 0 {
			remaining = min(remaining*2/3, 6*time.Second)
		}
		attempt, done := context.WithTimeout(ctx, remaining)
		req, err := http.NewRequestWithContext(attempt, http.MethodGet, url, nil)
		if err != nil {
			done()
			return false, err
		}
		req.Header.Set("User-Agent", "shadowvpn-probe/1")
		response, err := client.Do(req)
		if err == nil {
			response.Body.Close()
			if response.StatusCode == http.StatusNoContent {
				done()
				return i == 1, nil
			}
			err = fmt.Errorf("unexpected HTTP status %d", response.StatusCode)
		}
		done()
		failures = errors.Join(failures, err)
	}
	return false, failures
}

func probeThroughInstance(ctx context.Context, instance *core.Instance, timeout time.Duration) error {
	transport := &http.Transport{DialContext: instanceDial(instance), TLSHandshakeTimeout: timeout}
	defer transport.CloseIdleConnections()
	_, err := checkConnectivity(ctx, transport, timeout)
	return err
}
