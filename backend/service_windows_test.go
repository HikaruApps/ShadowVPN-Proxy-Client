//go:build windows

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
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
			if windows.GetNamedPipeServerProcessId(client, &pid) != nil || pid != uint32(os.Getpid()) {
				cancel()
				t.Fatal("failed to verify server")
			}
			cancel()
			server := os.NewFile(uintptr(h), "test server")
			bridge := os.NewFile(uintptr(client), "test bridge")
			testPipeExchange(t, server, bridge)
			continue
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

func testPipeExchange(t *testing.T, server, bridge *os.File) {
	t.Helper()
	defer server.Close()
	defer bridge.Close()
	for _, pair := range [][2]*os.File{{server, bridge}, {bridge, server}} {
		send, receive := pair[0], pair[1]
		const message = "test message"
		if _, err := send.WriteString(message); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, len(message))
		if _, err := io.ReadFull(receive, buf); err != nil || string(buf) != message {
			t.Fatal("pipe read failed", err)
		}
	}
	// Simulate the UI disappearing with the service blocked in Scan.
	closed := make(chan error, 1)
	go func() { _, err := server.Read(make([]byte, 1)); closed <- err }()
	bridge.Close()
	select {
	case err := <-closed:
		if !errors.Is(err, io.EOF) && !errors.Is(err, windows.ERROR_BROKEN_PIPE) {
			t.Fatal("unexpected EOF result", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("worker did not notice client exit")
	}
}

func TestNetworkWorkerOwnership(t *testing.T) {
	name := fmt.Sprintf(`Local\ShadowVPNWorkerTest-%d`, os.Getpid())
	ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
	defer cancel()
	release, err := claimWorker(ctx, name)
	if err != nil {
		t.Fatal(err)
	}
	_, busy := claimWorker(ctx, name)
	release()
	if !errors.Is(busy, context.DeadlineExceeded) {
		t.Fatalf("second worker claimed live network: %v", busy)
	}
	next, err := claimWorker(context.Background(), name)
	if err != nil {
		t.Fatal(err)
	}
	next()
}
