//go:build windows

package main

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const serviceName = "ShadowVPNNetwork"

var pipePath = windows.StringToUTF16Ptr(`\\.\pipe\ShadowVPNNetwork-v1`)

// This deployment is single-user. Both DPAPI and WinINet use the account
// running the service, so never allow LocalSystem or a shared service identity.
func runServiceMode(mode string) error {
	switch mode {
	case "--service-client":
		return bridgeWorker()
	case "--network-service":
		os.Stdout = os.Stderr
		return svc.Run(serviceName, networkService{})
	}
	return errors.New("unknown startup mode")
}

type networkService struct{}

func (networkService) Execute(_ []string, controls <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	status <- svc.Status{State: svc.StartPending}
	token := windows.GetCurrentProcessToken()
	user, err := token.GetTokenUser()
	if err != nil || !token.IsElevated() || !strings.HasPrefix(user.User.Sid.String(), "S-1-5-21-") {
		return false, uint32(windows.ERROR_ACCESS_DENIED)
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(A;;GA;;;" + user.User.Sid.String() + ")")
	exe, exeErr := os.Executable()
	if err != nil || exeErr != nil || checkPlatform() != nil {
		return false, uint32(windows.ERROR_INVALID_DATA)
	}
	// The service binary, DLL and data are installed together in a protected
	// folder. Never perform privileged cache writes into user-writable AppData.
	dir := filepath.Dir(exe)
	cacheRootDir = func() (string, error) { return filepath.Join(dir, "data"), nil }
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- serveWorkers(ctx, sd, filepath.Join(dir, "shadowvpn-core.exe")) }()
	running := svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	status <- running
	for {
		select {
		case <-done:
			return false, uint32(windows.ERROR_BROKEN_PIPE)
		case req := <-controls:
			switch req.Cmd {
			case svc.Interrogate:
				status <- running
			case svc.Stop, svc.Shutdown:
				status <- svc.Status{State: svc.StopPending, WaitHint: 25000}
				cancel()
				select {
				case <-done:
				case <-time.After(24 * time.Second):
					return false, uint32(windows.ERROR_TIMEOUT)
				}
				return false, 0
			}
		}
	}
}

// A single pipe instance owns the tunnel. Losing the UI closes the pipe,
// cancels the worker and runs its normal shutdown before the next session.
func serveWorkers(ctx context.Context, sd *windows.SECURITY_DESCRIPTOR, bridge string) error {
	sa := &windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(*sa))
	for ctx.Err() == nil {
		h, err := windows.CreateNamedPipe(pipePath, windows.PIPE_ACCESS_DUPLEX|windows.FILE_FLAG_FIRST_PIPE_INSTANCE|windows.FILE_FLAG_OVERLAPPED,
			windows.PIPE_REJECT_REMOTE_CLIENTS|windows.PIPE_TYPE_BYTE, 1, 65536, 65536, 0, sa)
		if err != nil {
			return err
		}
		if err = acceptPipe(ctx, h); err != nil {
			windows.CloseHandle(h)
			if errors.Is(err, windows.ERROR_NO_DATA) {
				continue
			}
			return err
		}
		var pid uint32
		if windows.GetNamedPipeClientProcessId(h, &pid) != nil || !isInstalledBridge(pid, bridge) {
			windows.CloseHandle(h)
			continue
		}
		conn := os.NewFile(uintptr(h), "ShadowVPN service")
		stop := context.AfterFunc(ctx, func() { conn.Close() })
		runWorker(ctx, conn, conn, nil)
		stop()
		conn.Close()
	}
	return ctx.Err()
}

func isInstalledBridge(pid uint32, path string) bool {
	proc, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(proc)
	buf := make([]uint16, 32768)
	n := uint32(len(buf))
	return windows.QueryFullProcessImageName(proc, 0, &buf[0], &n) == nil && strings.EqualFold(windows.UTF16ToString(buf[:n]), path)
}

func acceptPipe(ctx context.Context, h windows.Handle) error {
	event, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(event)
	op := &windows.Overlapped{HEvent: event}
	err = windows.ConnectNamedPipe(h, op)
	if errors.Is(err, windows.ERROR_PIPE_CONNECTED) {
		return nil
	}
	if !errors.Is(err, windows.ERROR_IO_PENDING) {
		return err
	}
	stopped := make(chan struct{})
	stop := context.AfterFunc(ctx, func() { windows.CancelIoEx(h, op); close(stopped) })
	var n uint32
	err = windows.GetOverlappedResult(h, op, &n, true)
	if !stop() {
		<-stopped
	}
	return err
}

// Authenticate the pipe server against SCM before sending any subscription
// data. SECURITY_IDENTIFICATION also prevents server-side impersonation.
func bridgeWorker() error {
	scm, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return err
	}
	defer windows.CloseServiceHandle(scm)
	handle, err := windows.OpenService(scm, windows.StringToUTF16Ptr(serviceName), windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return err
	}
	service := mgr.Service{Handle: handle}
	defer service.Close()
	deadline := time.Now().Add(20 * time.Second)
	for {
		h, err := windows.CreateFile(pipePath, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil, windows.OPEN_EXISTING,
			windows.SECURITY_SQOS_PRESENT|windows.SECURITY_IDENTIFICATION|windows.FILE_FLAG_OVERLAPPED, 0)
		if err == nil {
			conn := os.NewFile(uintptr(h), "ShadowVPN client")
			defer conn.Close()
			var pid uint32
			state, err := service.Query()
			if err != nil || state.State != svc.Running || state.ProcessId == 0 || windows.GetNamedPipeServerProcessId(h, &pid) != nil || pid != state.ProcessId {
				return errors.New("Не удалось подтвердить службу ShadowVPN")
			}
			go func() { _, _ = io.Copy(conn, os.Stdin); conn.Close() }()
			_, err = io.Copy(os.Stdout, conn)
			return err
		}
		if time.Now().After(deadline) || (!errors.Is(err, windows.ERROR_PIPE_BUSY) && !errors.Is(err, windows.ERROR_FILE_NOT_FOUND)) {
			return err
		}
		time.Sleep(150 * time.Millisecond)
	}
}
