package main

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

type probeTransport func(*http.Request) (*http.Response, error)

func (f probeTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestConnectivityFallback(t *testing.T) {
	for _, status := range []int{204, 200, 302, 503, 0} {
		attempts := 0
		transport := probeTransport(func(r *http.Request) (*http.Response, error) {
			attempts++
			code := status
			if attempts == 1 {
				if r.URL.String() != primaryCheckURL {
					t.Fatal(r.URL)
				}
				if code == 0 {
					<-r.Context().Done()
					return nil, r.Context().Err()
				}
			} else {
				if r.URL.String() != backupCheckURL {
					t.Fatal("unexpected redirect", r.URL)
				}
				code = 204
			}
			return &http.Response{StatusCode: code, Header: http.Header{"Location": []string{"https://portal.invalid"}}, Body: io.NopCloser(strings.NewReader(""))}, nil
		})
		backup, err := checkConnectivity(context.Background(), transport, 300*time.Millisecond)
		if err != nil || backup != (status != 204) || (attempts == 1) != (!backup) {
			t.Fatalf("primary=%d backup=%t attempts=%d err=%v", status, backup, attempts, err)
		}
	}
}
