//go:build windows

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// Exercise the service transport without starting a service or touching TUN,
// WFP, WinINET or the production pipe.
func TestServicePipe(t *testing.T) {
	name := windows.StringToUTF16Ptr(fmt.Sprintf(`\\.\pipe\ShadowVPNTest-%d`, os.Getpid()))
	for _, connect := range []bool{false, true} {
		h, err := windows.CreateNamedPipe(name, windows.PIPE_ACCESS_DUPLEX|windows.FILE_FLAG_FIRST_PIPE_INSTANCE|windows.FILE_FLAG_OVERLAPPED, windows.PIPE_REJECT_REMOTE_CLIENTS|windows.PIPE_TYPE_BYTE, 1, 4096, 4096, 0, nil)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		result := make(chan error, 1)
		go func() { result <- acceptPipe(ctx, h) }()
		if connect {
			client, err := windows.CreateFile(name, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil, windows.OPEN_EXISTING, windows.SECURITY_SQOS_PRESENT|windows.SECURITY_IDENTIFICATION|windows.FILE_FLAG_OVERLAPPED, 0)
			if err != nil {
				cancel()
				t.Fatal(err)
			}
			if err = <-result; err != nil {
				cancel()
				t.Fatal(err)
			}
			exe, err := os.Executable()
			var pid uint32
			if err != nil || windows.GetNamedPipeClientProcessId(h, &pid) != nil || pid != uint32(os.Getpid()) || !isInstalledBridge(pid, exe) || isInstalledBridge(pid, exe+".different") {
				cancel()
				t.Fatal("failed to verify client")
			}
			windows.CloseHandle(client)
		} else {
			cancel()
			if err = <-result; !errors.Is(err, windows.ERROR_OPERATION_ABORTED) {
				t.Fatalf("expected canceled accept, got %v", err)
			}
		}
		cancel()
		windows.CloseHandle(h)
	}
}
