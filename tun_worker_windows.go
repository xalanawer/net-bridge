// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	tunPipePrefix        = `\\.\pipe\NetBridge-TUN-`
	tunWorkerGlobalMutex = `Global\NetBridge.TunWorker`
	maxTunIPCMessageSize = 1 << 20 // 1 MiB cap per JSON IPC frame
	tunWorkerIdleTimeout = 10 * time.Minute
	tunStartWaitTimeout  = 65 * time.Second
	tunStopWaitTimeout   = 40 * time.Second
)

var (
	shell32DLL          = windows.NewLazySystemDLL("shell32.dll")
	procShellExecuteExW = shell32DLL.NewProc("ShellExecuteExW")
)

type tunCommand struct {
	Command string           `json:"command"`
	Start   *tunStartRequest `json:"start,omitempty"`
}

type tunStartRequest struct {
	LogRoutes    bool             `json:"logRoutes,omitempty"`
	Config       config           `json:"config"`
	UDP          *hysteriaProfile `json:"udp,omitempty"`
	DiscordUDP   *hysteriaProfile `json:"discordUdp,omitempty"`
	Access       *managedAccess   `json:"access,omitempty"`
	BackupAccess *managedAccess   `json:"backupAccess,omitempty"`
	LocalSecret  string
	ToolsDir     string `json:"toolsDir"`
}

type tunReply struct {
	Visits    []siteVisit `json:"visits,omitempty"`
	Event     string
	Message   string
	Retryable bool              `json:",omitempty"`
	Health    *connectionHealth `json:"health,omitempty"`
}

type tunReadySignal struct {
	Warning string
	Health  connectionHealth
}

// Only a cleanly torn-down, previously ready sing-box session is retryable.
// Direct type checks are intentional. A cleanup error disqualifies recovery.
type retryableTunExit struct{ error }

func withTunCleanupError(result, cleanup error) error {
	if cleanup == nil {
		return result
	}
	return errors.Join(result, cleanup)
}

func disconnectedReply(err error) tunReply {
	reply := tunReply{Event: "disconnected"}
	if err != nil {
		reply.Message = err.Error()
		_, reply.Retryable = err.(retryableTunExit)
	}
	return reply
}

type tunWorker struct {
	closeOnce sync.Once
	conn      *os.File
	process   windows.Handle
	cancel    context.CancelFunc
	replies   <-chan tunReply
}

func readTunMessages[T any](ctx context.Context, conn *os.File) <-chan T {
	messages := make(chan T)
	go func() {
		defer close(messages)
		reader := bufio.NewReaderSize(conn, 16<<10)
		for {
			line, err := readLimitedLine(reader, maxTunIPCMessageSize)
			if err != nil {
				return
			}
			if len(bytes.TrimSpace(line)) == 0 {
				clear(line)
				continue
			}
			var message T
			err = decodeTunFrame(line, &message)
			clear(line)
			if err != nil {
				return
			}
			select {
			case messages <- message:
			case <-ctx.Done():
				return
			}
		}
	}()
	return messages
}

func decodeTunFrame(frame []byte, message any) error {
	frame = bytes.TrimSpace(frame)
	if len(frame) == 0 || frame[0] != '{' || !utf8.Valid(frame) {
		return errors.New("invalid IPC message")
	}
	decoder := json.NewDecoder(bytes.NewReader(frame))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(message); err != nil {
		return err
	}
	if len(bytes.TrimSpace(frame[decoder.InputOffset():])) != 0 {
		return errors.New("trailing data in IPC message")
	}
	return nil
}

func readLimitedLine(reader *bufio.Reader, limit int) ([]byte, error) {
	var line []byte
	for {
		chunk, err := reader.ReadSlice('\n')
		if len(chunk) > limit-len(line) {
			clear(line)
			return nil, errors.New("IPC message exceeds maximum size")
		}
		line = append(line, chunk...)
		if err == nil {
			return line, nil
		}
		if !errors.Is(err, bufio.ErrBufferFull) {
			if errors.Is(err, io.EOF) && len(line) > 0 {
				clear(line)
				return nil, io.ErrUnexpectedEOF
			}
			return nil, err
		}
	}
}

func (w *tunWorker) close() {
	if w == nil {
		return
	}
	w.closeOnce.Do(w.shutdown)
}

func (w *tunWorker) shutdown() {
	w.cancel()
	if w.conn != nil {
		_ = w.conn.Close()
	}
	if w.process != 0 {
		// Wait for the elevated worker to observe pipe EOF and finish tearing
		// down Wintun/NRPT before allowing a subsequent worker launch.
		_, _ = windows.WaitForSingleObject(w.process, 15000)
		_ = windows.CloseHandle(w.process)
		w.process = 0
	}
}

func (w *tunWorker) send(command tunCommand) error {
	data, err := json.Marshal(command)
	if err != nil {
		return err
	}
	data = append(data, '\n')
	defer clear(data)
	if len(data) > maxTunIPCMessageSize {
		return errors.New("конфигурация TUN превышает допустимый размер")
	}
	if err := w.conn.SetWriteDeadline(time.Now().Add(3 * time.Second)); err != nil {
		return err
	}
	_, err = w.conn.Write(data)
	return err
}

func launchTunWorker(ctx context.Context, requestElevation func()) (*tunWorker, error) {
	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil {
		return nil, err
	}
	id := hex.EncodeToString(random[:])
	name, _ := windows.UTF16PtrFromString(tunPipePrefix + id)
	operation := "open"
	elevatedOnly := false
	if !windows.GetCurrentProcessToken().IsElevated() {
		operation = "runas"
		elevatedOnly = true
	}
	sa, err := tunPipeSecurityAttributesForElevation(elevatedOnly)
	if err != nil {
		return nil, err
	}
	handle, err := windows.CreateNamedPipe(name,
		windows.PIPE_ACCESS_DUPLEX|windows.FILE_FLAG_OVERLAPPED|windows.FILE_FLAG_FIRST_PIPE_INSTANCE,
		windows.PIPE_REJECT_REMOTE_CLIENTS, 1, 65536, 65536, 0, sa)
	runtime.KeepAlive(sa)
	if err != nil {
		return nil, err
	}
	owned := true
	defer func() {
		if owned {
			windows.CloseHandle(handle)
		}
	}()

	executable, err := os.Executable()
	if err != nil {
		return nil, err
	}
	args := []string{
		"--tun-worker", id,
		"--parent", strconv.Itoa(os.Getpid()),
	}
	if elevatedOnly {
		requestElevation()
	}
	verb, _ := windows.UTF16PtrFromString(operation)
	file, _ := windows.UTF16PtrFromString(executable)
	parameters, _ := windows.UTF16PtrFromString(strings.Join(args, " "))
	process, err := launchTunWorkerProcess(verb, file, parameters)
	if err != nil {
		return nil, fmt.Errorf("не удалось запустить процесс TUN в Windows: %w", err)
	}
	keepProcess := false
	defer func() {
		if !keepProcess && process != 0 {
			_ = windows.TerminateProcess(process, 1)
			_ = windows.CloseHandle(process)
		}
	}()
	expectedPID, err := windows.GetProcessId(process)
	if err != nil {
		return nil, fmt.Errorf("не удалось определить запущенный процесс TUN: %w", err)
	}

	startup, cancelStartup := context.WithTimeout(ctx, 20*time.Second)
	defer cancelStartup()
	if err := acceptTunPipeWithProcess(startup, handle, process); err != nil {
		return nil, fmt.Errorf("не удалось подключиться к процессу TUN: %w", err)
	}
	var clientPID uint32
	if err := windows.GetNamedPipeClientProcessId(handle, &clientPID); err != nil {
		return nil, fmt.Errorf("не удалось определить процесс TUN: %w", err)
	}
	if clientPID != expectedPID {
		return nil, errors.New("к каналу подключился другой процесс TUN")
	}
	conn := os.NewFile(uintptr(handle), tunPipePrefix+id)
	owned = false
	workerContext, cancelWorker := context.WithCancel(context.Background())
	worker := &tunWorker{conn: conn, process: process, cancel: cancelWorker, replies: readTunMessages[tunReply](workerContext, conn)}
	keepProcess = true
	select {
	case message, ok := <-worker.replies:
		if ok && message.Event == "ready" {
			return worker, nil
		}
		if ok && message.Event == "startup-error" {
			worker.close()
			return nil, errors.New(message.Message)
		}
	case <-startup.Done():
	}
	worker.close()
	return nil, errors.New("процесс TUN не подтвердил запуск")
}

func launchTunWorkerProcess(verb, file, parameters *uint16) (windows.Handle, error) {
	const (
		seeMaskNoCloseProcess = 0x40
		seeMaskNoAsync        = 0x100
		seeMaskFlagNoUI       = 0x400
	)
	type shellExecuteInfo struct {
		size, mask                  uint32
		window                      windows.Handle
		verb, file, parameters, cwd *uint16
		show                        int32
		instance, itemID            uintptr
		class                       *uint16
		classKey                    windows.Handle
		hotKey                      uint32
		iconOrMonitor, process      windows.Handle
	}
	var cwdPtr *uint16
	if sysDir, sysErr := windows.GetSystemDirectory(); sysErr == nil && sysDir != "" {
		cwdPtr, _ = windows.UTF16PtrFromString(sysDir)
	}
	info := shellExecuteInfo{
		mask: seeMaskNoCloseProcess | seeMaskNoAsync | seeMaskFlagNoUI,
		verb: verb, file: file, parameters: parameters, cwd: cwdPtr, show: windows.SW_HIDE,
	}
	info.size = uint32(unsafe.Sizeof(info))
	ok, _, err := procShellExecuteExW.Call(uintptr(unsafe.Pointer(&info)))
	runtime.KeepAlive(cwdPtr)
	runtime.KeepAlive(&info)
	if ok == 0 {
		return 0, err
	}
	if info.process == 0 {
		return 0, errors.New("не удалось получить дескриптор процесса TUN в Windows")
	}
	return info.process, nil
}

func acceptTunPipe(ctx context.Context, handle windows.Handle) error {
	return acceptTunPipeWithProcess(ctx, handle, 0)
}

func acceptTunPipeWithProcess(ctx context.Context, handle, process windows.Handle) error {
	event, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(event)
	request := windows.Overlapped{HEvent: event}
	err = windows.ConnectNamedPipe(handle, &request)
	if err == nil || errors.Is(err, windows.ERROR_PIPE_CONNECTED) {
		return nil
	}
	if !errors.Is(err, windows.ERROR_IO_PENDING) {
		return err
	}
	handles := []windows.Handle{event}
	if process != 0 {
		handles = append(handles, process)
	}
	var transferred uint32
	for ctx.Err() == nil {
		status, err := windows.WaitForMultipleObjects(handles, false, 100)
		if status == windows.WAIT_OBJECT_0 && err == nil {
			return windows.GetOverlappedResult(handle, &request, &transferred, false)
		}
		if process != 0 && status == windows.WAIT_OBJECT_0+1 && err == nil {
			windows.CancelIoEx(handle, &request)
			windows.GetOverlappedResult(handle, &request, &transferred, true)
			return errors.New("процесс TUN завершился до подключения")
		}
		if err != nil {
			windows.CancelIoEx(handle, &request)
			windows.GetOverlappedResult(handle, &request, &transferred, true)
			return err
		}
	}
	windows.CancelIoEx(handle, &request)
	windows.GetOverlappedResult(handle, &request, &transferred, true)
	return ctx.Err()
}

func (a *controller) serveGlobal(s *session) (result error) {
	return a.serveGlobalAttempt(s, true)
}

func (a *controller) serveGlobalAttempt(s *session, allowReusedRetry bool) (result error) {
	a.mu.Lock()
	worker := a.worker
	a.mu.Unlock()

	reused := false
	if worker != nil {
		select {
		case <-worker.replies:
			worker.close()
			a.mu.Lock()
			if a.worker == worker {
				a.worker = nil
			}
			a.mu.Unlock()
			worker = nil
		default:
			reused = true
		}
	}
	if worker == nil {
		if s.recovering {
			return errors.New("процесс TUN недоступен для автоматического восстановления")
		}
		var err error
		worker, err = launchTunWorker(s.Context, func() {
			a.mu.Lock()
			defer a.mu.Unlock()
			if s.Err() == nil {
				a.state.Message = "Подтвердите запуск сетевого адаптера в Windows"
				a.notifyLocked()
			}
		})
		if err != nil {
			return err
		}
		a.mu.Lock()
		a.worker = worker
		a.mu.Unlock()
	}
	if s.Err() != nil {
		return nil
	}

	// Decrypt DPAPI secrets in the interactive user's session so standard
	// Windows accounts with over-the-shoulder UAC elevation work cleanly.
	a.mu.Lock()
	snap, work, preset := s.config, a.work, a.preset
	logRoutes := a.routeLogging
	toolsDir := a.tools
	rootWork := a.rootWork
	a.mu.Unlock()
	c := a.effectiveConfigFrom(snap, work, preset)
	c.Transport = "global"
	// Profile metadata is desktop-only and can otherwise crowd out the
	// session settings in a bounded IPC frame.
	c.Profiles = nil
	if err := c.validate(); err != nil {
		return err
	}

	reusable := false
	var restoreProxy func() error
	defer func() {
		if restoreProxy != nil {
			result = withTunCleanupError(result, restoreProxy())
			flushWindowsDNS()
		}
		if !reusable {
			worker.close()
			a.mu.Lock()
			if a.worker == worker {
				a.worker = nil
			}
			a.mu.Unlock()
		}
	}()

	if c.LockLocalProxy {
		c.localSecret = newAccessID()
	}
	startReq := &tunStartRequest{
		LogRoutes:    logRoutes,
		LocalSecret:  c.localSecret,
		Config:       c,
		UDP:          c.UDP,
		DiscordUDP:   c.DiscordUDP,
		Access:       c.Access,
		BackupAccess: c.BackupAccess,
		ToolsDir:     toolsDir,
	}
	if err := worker.send(tunCommand{Command: "start", Start: startReq}); err != nil {
		if reused && allowReusedRetry && !s.recovering && s.Err() == nil {
			worker.close()
			a.mu.Lock()
			if a.worker == worker {
				a.worker = nil
			}
			a.mu.Unlock()
			reusable = true
			return a.serveGlobalAttempt(s, false)
		}
		return fmt.Errorf("не удалось запустить TUN: %w", err)
	}
	timer := time.NewTimer(tunStartWaitTimeout)
	defer timer.Stop()
	deadline := timer.C
	var trafficTicker *time.Ticker
	var trafficC <-chan time.Time
	defer func() {
		if trafficTicker != nil {
			trafficTicker.Stop()
		}
	}()
	cancelled := s.Done()
	stopping := false
	connected := false
	var proxyErr error
	watchCtx, stopHealth := context.WithCancel(s.Context)
	defer stopHealth()
	for {
		select {
		case <-trafficC:
			// Read OS interface counters outside a.mu to avoid lock contention.
			sample, found := a.traffic.sample()
			now := time.Now()
			a.mu.Lock()
			if a.applyTrafficSampleLocked(now, sample, found) {
				a.notifyLocked()
			}
			a.mu.Unlock()
		case <-cancelled:
			cancelled = nil
			stopping = true
			if trafficTicker != nil {
				trafficTicker.Stop()
				trafficTicker = nil
				trafficC = nil
			}
			a.mu.Lock()
			// finishSessionLocked retries persistence after the worker stops.
			_ = a.captureTrafficLocked(time.Now())
			a.mu.Unlock()
			if err := worker.send(tunCommand{Command: "stop"}); err != nil {
				return fmt.Errorf("не удалось остановить TUN: %w", err)
			}
			timer.Reset(tunStopWaitTimeout)
			deadline = timer.C
		case <-deadline:
			if stopping {
				return errors.New("процесс TUN не подтвердил отключение")
			}
			return errors.New("процесс TUN не подтвердил подключение")
		case reply, ok := <-worker.replies:
			if !ok {
				if reused && allowReusedRetry && !connected && !stopping && !s.recovering && s.Err() == nil {
					worker.close()
					a.mu.Lock()
					if a.worker == worker {
						a.worker = nil
					}
					a.mu.Unlock()
					reusable = true
					return a.serveGlobalAttempt(s, false)
				}
				return errors.New("процесс TUN завершился")
			}
			switch reply.Event {
			case "sites":
				if logRoutes && connected && !stopping {
					a.receiveSites(s, reply.Visits)
				}
			case "connected":
				if !stopping {
					connected = true
					timer.Stop()
					deadline = nil
					restore := func() error { return nil }
					var err error
					if !c.KeepSystemProxy {
						restore, err = suspendSystemProxy(rootWork)
					}
					if err != nil {
						proxyErr = fmt.Errorf("не удалось временно отключить системный прокси: %w", err)
						stopping = true
						cancelled = nil
						if sendErr := worker.send(tunCommand{Command: "stop"}); sendErr != nil {
							return errors.Join(proxyErr, sendErr)
						}
						timer.Reset(tunStopWaitTimeout)
						deadline = timer.C
						continue
					}
					restoreProxy = restore
					a.mu.Lock()
					if s.Err() == nil {
						s.config.localSecret = c.localSecret
						a.state.Phase = "ready"
						a.state.HealthWarning = reply.Message
						a.state.CheckWarning, a.state.NetworkWarning = "", ""
						a.state.Issue = false
						if reply.Health != nil {
							a.state.Health = *reply.Health
						} else {
							a.state.Health = connectionHealth{Adapter: healthOK, TCP: healthOK, VPS: healthOK}
							if c.UDPEnabled {
								a.state.Health.UDP = healthUnknown
							} else {
								a.state.Health.UDP = healthDisabled
							}
						}
						a.state.MessageKind = msgKindSuccess
						a.state.Message = "Глобальный режим Windows включён"
						if reply.Message != "" || a.state.Health.degraded() {
							a.state.MessageKind = msgKindWarning
							a.state.Issue = true
							a.state.NoticeSeq++
							if reply.Message != "" {
								a.state.Message += ". " + reply.Message
							}
						}
						a.beginSessionTrafficLocked(time.Now())
						a.notifyLocked()
					}
					initialHealth := a.state.Health
					a.mu.Unlock()
					if trafficTicker == nil {
						go a.watchRelay(watchCtx, s, c, reply.Message, initialHealth)
						trafficTicker = time.NewTicker(time.Second)
						trafficC = trafficTicker.C
					}
				}
			case "disconnected":
				reusable = true
				if proxyErr != nil {
					if reply.Message != "" {
						return errors.Join(proxyErr, errors.New(reply.Message))
					}
					return proxyErr
				}
				if reply.Message != "" {
					if reply.Retryable && restoreProxy != nil && s.Err() == nil && !stopping {
						return retryableTunExit{errors.New(reply.Message)}
					}
					return errors.New(reply.Message)
				}
				if s.Err() == nil {
					return errors.New("сетевой адаптер NetBridge отключился")
				}
				return nil
			}
		}
	}
}

func runTunWorker(id string, parentPID uint32) error {
	if !windows.GetCurrentProcessToken().IsElevated() {
		return errors.New("для TUN нужны права администратора")
	}
	if token, err := hex.DecodeString(id); err != nil || len(token) != 16 {
		return errors.New("неверный идентификатор процесса TUN")
	}
	executable, err := os.Executable()
	if err != nil {
		return err
	}
	name := tunPipePrefix + id
	path, _ := windows.UTF16PtrFromString(name)
	// The unelevated desktop process must never impersonate this endpoint.
	handle, err := windows.CreateFile(path, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_OVERLAPPED|windows.SECURITY_SQOS_PRESENT|windows.SECURITY_IDENTIFICATION, 0)
	if err != nil {
		return err
	}
	var owner uint32
	if err := windows.GetNamedPipeServerProcessId(handle, &owner); err != nil || owner != parentPID {
		windows.CloseHandle(handle)
		return errors.New("процесс TUN отклонил неизвестного владельца канала")
	}
	if err := verifyPeerExecutable(owner, executable); err != nil {
		windows.CloseHandle(handle)
		return err
	}
	conn := os.NewFile(uintptr(handle), name)
	defer conn.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	commands := readTunMessages[tunCommand](ctx, conn)
	encoder := json.NewEncoder(conn)
	writeReply := func(reply tunReply) error {
		if err := conn.SetWriteDeadline(time.Now().Add(3 * time.Second)); err != nil {
			return err
		}
		return encoder.Encode(reply)
	}
	send := func(event, message string) error {
		return writeReply(tunReply{Event: event, Message: message})
	}

	// Enforce a machine-wide singleton lock across Windows sessions so two
	// elevated workers can never race on Wintun, ProgramData, or HKLM NRPT.
	mutexSA, saErr := adminOnlyMutexSecurityAttributes()
	if saErr != nil {
		return errors.Join(saErr, send("startup-error", saErr.Error()))
	}
	mutexName, _ := windows.UTF16PtrFromString(tunWorkerGlobalMutex)
	workerMutex, mutexErr := windows.CreateMutex(mutexSA, true, mutexName)
	runtime.KeepAlive(mutexSA)
	if workerMutex != 0 {
		defer windows.CloseHandle(workerMutex)
	}
	if errors.Is(mutexErr, windows.ERROR_ALREADY_EXISTS) {
		msg := "другой процесс NetBridge TUN уже активен в системе"
		return errors.Join(errors.New(msg), send("startup-error", msg))
	}
	if mutexErr != nil {
		return errors.Join(mutexErr, send("startup-error", mutexErr.Error()))
	}

	runtimeDir, stateDir, logsDir, err := prepareSecureWorkerDirs()
	if err == nil {
		cleanupStaleTunLogs(logsDir)
		if !tunnelInterfaceReady() {
			err = restoreLegacyDNS(ctx, filepath.Join(stateDir, "legacy-dns.before.json"))
		}
	}
	if err != nil {
		return errors.Join(err, send("startup-error", err.Error()))
	}
	if err := send("ready", ""); err != nil {
		return err
	}
	ready := make(chan tunReadySignal)
	var visits chan siteVisit
	var siteTicker *time.Ticker
	var siteTick <-chan time.Time
	stopSites := func() {
		if siteTicker != nil {
			siteTicker.Stop()
		}
		siteTicker, siteTick, visits = nil, nil, nil
	}
	defer stopSites()
	var stop context.CancelFunc
	var done <-chan error
	defer func() {
		if stop != nil {
			stop()
			<-done
		}
	}()
	idleTimer := time.NewTimer(tunWorkerIdleTimeout)
	defer idleTimer.Stop()
	idleC := idleTimer.C
	for {
		select {
		case <-idleC:
			if stop == nil {
				return nil
			}
		case command, ok := <-commands:
			if !ok {
				return nil
			}
			switch command.Command {
			case "start":
				if stop == nil {
					if command.Start == nil {
						if err := send("disconnected", "отсутствует конфигурация сеанса TUN"); err != nil {
							return err
						}
						continue
					}
					req := *command.Start
					if req.Config.HTTPPort < 1024 || req.Config.SOCKSPort < 1024 {
						if err := send("disconnected", "локальные порты HTTP и SOCKS5 должны быть не меньше 1024"); err != nil {
							return err
						}
						continue
					}
					idleTimer.Stop()
					idleC = nil
					active, cancelActive := context.WithCancel(ctx)
					stop = cancelActive
					result := make(chan error, 1)
					done = result
					if req.LogRoutes {
						visits = make(chan siteVisit, siteBatchSize)
					}
					go func(sites chan<- siteVisit) {
						result <- runTunSession(active, req, runtimeDir, stateDir, sites, func(message string, health connectionHealth) {
							select {
							case ready <- tunReadySignal{Warning: message, Health: health}:
							case <-active.Done():
							}
						})
					}(visits)
				}
			case "stop":
				if stop != nil {
					stop()
				}
			}
		case <-siteTick:
			if len(visits) > 0 {
				batch := make([]siteVisit, len(visits))
				for i := range batch {
					batch[i] = <-visits
				}
				if err := writeReply(tunReply{Event: "sites", Visits: batch}); err != nil {
					return err
				}
			}
		case sig := <-ready:
			if visits != nil {
				siteTicker = time.NewTicker(250 * time.Millisecond)
				siteTick = siteTicker.C
			}
			h := sig.Health
			if err := writeReply(tunReply{Event: "connected", Message: sig.Warning, Health: &h}); err != nil {
				return err
			}
		case err := <-done:
			stopSites()
			stop()
			stop, done = nil, nil
			idleTimer.Reset(tunWorkerIdleTimeout)
			idleC = idleTimer.C
			if err := writeReply(disconnectedReply(err)); err != nil {
				return err
			}
		}
	}
}
