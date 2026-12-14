// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"os"
	"runtime"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func TestStopClearsPendingReconnect(t *testing.T) {
	a := newController(config{}, "", t.TempDir())
	defer a.close()
	a.reconnect = true
	a.state.Phase = "stopping"
	if !a.status().CanStop {
		t.Fatal("automatic reconnect cannot be cancelled")
	}
	a.stop()
	if got := a.status(); got.CanStop || got.Phase != "idle" || a.reconnect {
		t.Fatalf("stop left a pending reconnect: %+v", got)
	}
}

func TestTunWorkerLaunchReturnsChildHandle(t *testing.T) {
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	file, err := windows.UTF16PtrFromString(executable)
	if err != nil {
		t.Fatal(err)
	}
	verb, _ := windows.UTF16PtrFromString("open")
	args, _ := windows.UTF16PtrFromString("-test.run=^$")
	child, err := launchTunWorkerProcess(verb, file, args)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(child)
	pid, err := windows.GetProcessId(child)
	if err != nil || pid == 0 || pid == uint32(os.Getpid()) {
		t.Fatalf("unexpected child PID %d: %v", pid, err)
	}
	if status, err := windows.WaitForSingleObject(child, 5000); err != nil || status != windows.WAIT_OBJECT_0 {
		t.Fatalf("child did not finish: status %d, error %v", status, err)
	}
}

func TestTunWorkerPipeCarriesRepeatedCommands(t *testing.T) {
	name := tunPipePrefix + rand.Text()
	path, err := windows.UTF16PtrFromString(name)
	if err != nil {
		t.Fatal(err)
	}
	sa, err := tunPipeSecurityAttributes()
	if err != nil {
		t.Fatal(err)
	}
	serverHandle, err := windows.CreateNamedPipe(path,
		windows.PIPE_ACCESS_DUPLEX|windows.FILE_FLAG_OVERLAPPED|windows.FILE_FLAG_FIRST_PIPE_INSTANCE,
		windows.PIPE_REJECT_REMOTE_CLIENTS, 1, 65536, 65536, 0, sa)
	runtime.KeepAlive(sa)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	accepted := make(chan error, 1)
	go func() { accepted <- acceptTunPipe(ctx, serverHandle) }()
	clientHandle, err := windows.CreateFile(path, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_OVERLAPPED|windows.SECURITY_SQOS_PRESENT|windows.SECURITY_IDENTIFICATION, 0)
	if err != nil {
		cancel()
		<-accepted
		windows.CloseHandle(serverHandle)
		t.Fatal(err)
	}
	client := os.NewFile(uintptr(clientHandle), name)
	defer client.Close()
	if err := <-accepted; err != nil {
		windows.CloseHandle(serverHandle)
		t.Fatal(err)
	}
	var clientPID uint32
	if err := windows.GetNamedPipeClientProcessId(serverHandle, &clientPID); err != nil {
		windows.CloseHandle(serverHandle)
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		windows.CloseHandle(serverHandle)
		t.Fatal(err)
	}
	if err := verifyPeerExecutable(clientPID, exe); err != nil {
		windows.CloseHandle(serverHandle)
		t.Fatalf("verifyPeerExecutable failed for self: %v", err)
	}
	conn := os.NewFile(uintptr(serverHandle), name)
	workerContext, stopWorker := context.WithCancel(ctx)
	worker := &tunWorker{conn: conn, cancel: stopWorker, replies: readTunMessages[tunReply](workerContext, conn)}
	defer worker.close()

	commands := readTunMessages[tunCommand](ctx, client)
	replies := json.NewEncoder(client)
	for _, name := range []string{"start", "stop", "start", "stop"} {
		cmd := tunCommand{Command: name}
		if name == "start" {
			cmd.Start = &tunStartRequest{
				Config:   config{Transport: "global", HTTPPort: 8080, SOCKSPort: 1080},
				ToolsDir: t.TempDir(),
			}
		}
		if err := worker.send(cmd); err != nil {
			t.Fatal(err)
		}
		select {
		case got := <-commands:
			if got.Command != name {
				t.Fatalf("command = %q, want %q", got.Command, name)
			}
			if name == "start" && (got.Start == nil || got.Start.Config.HTTPPort != 8080) {
				t.Fatalf("start payload lost: %+v", got.Start)
			}
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
		if err := replies.Encode(tunReply{Event: name}); err != nil {
			t.Fatal(err)
		}
		select {
		case got := <-worker.replies:
			if got.Event != name {
				t.Fatalf("event = %q, want %q", got.Event, name)
			}
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}

	worker.close()
	select {
	case _, ok := <-commands:
		if ok {
			t.Fatal("worker connection remained open after the desktop closed")
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
}
