// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"golang.org/x/sys/windows"
)

var (
	appVersion = "dev"
	appCommit  = "none"
	appDate    = "unknown"
)

var quietMode bool

func main() {
	// Restrict DLL search order for all non-KnownDLL transitive dependencies to System32
	// before any Win32/network APIs run, blocking side-loading from portable directories.
	_ = windows.SetDefaultDllDirectories(windows.LOAD_LIBRARY_SEARCH_SYSTEM32)
	if err := run(); err != nil {
		if !quietMode {
			message, _ := windows.UTF16PtrFromString(err.Error())
			title, _ := windows.UTF16PtrFromString("NetBridge")
			windows.MessageBox(0, message, title, 0x10)
		}
		os.Exit(1)
	}
}

func run() (result error) {
	proxyGuard := flag.Bool("proxy-guard", false, "восстановить прокси при потере родительского процесса")
	recoverProxy := flag.Bool("recover-proxy", false, "восстановить системный прокси после аварийного завершения")
	publish := flag.Bool("publish-domains", false, "опубликовать правила Full VPS")
	showVersion := flag.Bool("version", false, "показать версию NetBridge")
	updateAck := flag.Bool("update-ack", false, "confirm startup to updater")
	afterUpdate := flag.Uint("after-update", 0, "дождаться выхода предыдущей версии")
	profileFlag := flag.String("config", "", "путь к локальному JSON-профилю")
	tunnelWorker := flag.String("tun-worker", "", "внутренний процесс TUN")
	parentPID := flag.Uint("parent", 0, "идентификатор основного процесса")
	windowsStartup := flag.Bool("windows-startup", false, "запуск из автозагрузки Windows")
	freshClient := flag.Bool("fresh-client", false, "открыть отдельный профиль для проверки первого запуска")
	uninstallCleanup := flag.Bool("uninstall-cleanup", false, "очистить системное состояние при удалении")
	machineCleanup := flag.Bool("cleanup-machine", false, "очистить системное состояние TUN")
	quiet := flag.Bool("quiet", false, "не показывать диалоговые окна об ошибках")
	flag.Parse()
	quietMode = *quiet
	if *proxyGuard {
		return runProxyGuard()
	}
	if *recoverProxy {
		return runRecoverProxy()
	}
	if *showVersion {
		printVersion()
		return nil
	}
	if *afterUpdate != 0 {
		if *updateAck {
			if _, err := loadConfig(*profileFlag); err != nil {
				return err
			}
			if _, err := io.WriteString(os.Stdout, startupAck); err != nil {
				return err
			}
		}
		if err := waitForUpdateParent(uint32(*afterUpdate)); err != nil {
			return err
		}
		if *updateAck {
			quietMode = false
		}
	}
	if *machineCleanup {
		if !windows.GetCurrentProcessToken().IsElevated() {
			return errors.New("для очистки TUN нужны права администратора")
		}
		return cleanupMachineRuntime()
	}
	if *uninstallCleanup {
		return runUninstallCleanup(*quiet)
	}
	if *tunnelWorker != "" {
		if err := runTunWorker(*tunnelWorker, uint32(*parentPID)); err != nil {
			os.Exit(1)
		}
		return nil
	}
	if *publish {
		return publishFromCLI()
	}
	mutexName, _ := windows.UTF16PtrFromString(`Local\NetBridge.Desktop`)
	mutex, err := windows.CreateMutex(nil, true, mutexName)
	if mutex != 0 {
		defer windows.CloseHandle(mutex)
	}
	if errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		if *windowsStartup || showExistingWindow() {
			return nil
		}
		return errors.New("NetBridge уже запущен")
	}
	if err != nil {
		return err
	}

	if *afterUpdate != 0 && *updateAck {
		defer func() {
			if result != nil {
				result = errors.Join(result, rollbackPendingUpdate())
			}
		}()
	}
	cache, err := os.UserCacheDir()
	if err != nil {
		return err
	}
	work := filepath.Join(cache, "NetBridge")
	if err := os.MkdirAll(work, 0700); err != nil {
		return err
	}
	// Recover system proxy and remove stale ephemeral test profiles if a previous session crashed.
	var proxyRestoreWarning string
	if !tunnelInterfaceReady() {
		if err := restoreSystemProxy(work); err != nil {
			// Keep the snapshot on disk and surface a visible warning in the GUI
			// rather than locking the user out of recovery controls.
			proxyRestoreWarning = fmt.Sprintf("Не удалось восстановить системный прокси Windows (%v). Снимок сохранён для повторной попытки.", err)
		}
	}
	cleanupTestClients(work)

	profile := *profileFlag
	if profile == "" {
		exe, err := os.Executable()
		if err != nil {
			return err
		}
		profile = filepath.Join(work, "client.json")
		exeDir := filepath.Dir(exe)
		if !isUntrustedPortableDir(exeDir) {
			local := filepath.Join(exeDir, "client.local.json")
			if ok, err := isRegularNonReparse(local); err == nil && ok {
				profile = local
			}
		}
	}
	profile, err = filepath.Abs(profile)
	if err != nil {
		return err
	}
	c, err := loadConfig(profile)
	if err != nil {
		return err
	}
	c.Transport = "global"
	c.DNSEnabled = true
	profileOverride := ""
	if *profileFlag != "" {
		profileOverride = profile
	}
	a := newController(c, profile, work)
	if proxyRestoreWarning != "" {
		a.mu.Lock()
		a.state.ProxyRestoreWarning = proxyRestoreWarning
		a.state.Issue = true
		a.state.MessageKind = msgKindWarning
		a.state.Message = proxyRestoreWarning
		a.mu.Unlock()
	}
	defer a.close()
	if *freshClient {
		if err := a.startCleanClient(); err != nil {
			return err
		}
	}
	return runDesktop(a, profileOverride, *windowsStartup && !*freshClient)
}

func normalizePathForCompare(p string) string {
	if p == "" {
		return ""
	}
	clean := filepath.Clean(p)
	// A new extraction directory can have a missing suffix. GetLongPathName
	// only expands short aliases in an existing path, so resolve its nearest
	// existing ancestor first, preserving the uncreated components.
	var tail []string
	for {
		if _, err := os.Lstat(clean); !os.IsNotExist(err) {
			break
		}
		parent := filepath.Dir(clean)
		if parent == clean {
			break
		}
		tail = append(tail, filepath.Base(clean))
		clean = parent
	}
	if resolved, err := filepath.EvalSymlinks(clean); err == nil && resolved != "" {
		clean = filepath.Clean(resolved)
	}
	if ptr, err := windows.UTF16PtrFromString(clean); err == nil {
		buf := make([]uint16, 260)
		for {
			n, err := windows.GetLongPathName(ptr, &buf[0], uint32(len(buf)))
			if err != nil || n == 0 {
				break
			}
			if int(n) < len(buf) {
				clean = filepath.Clean(windows.UTF16ToString(buf[:n]))
				break
			}
			if len(buf) >= 32768 {
				break
			}
			buf = make([]uint16, int(n)+1)
		}
	}
	for i := len(tail) - 1; i >= 0; i-- {
		clean = filepath.Join(clean, tail[i])
	}
	return strings.ToLower(clean)
}

func isSameOrSubdir(path, base string) bool {
	if path == "" || base == "" {
		return false
	}
	if path == base {
		return true
	}
	rel, err := filepath.Rel(base, path)
	if err != nil {
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel))
}

func isUntrustedPortableDir(dir string) bool {
	clean := normalizePathForCompare(dir)
	if clean == "" {
		return true
	}
	var untrusted []string
	for _, candidate := range []string{os.TempDir(), os.Getenv("TEMP"), os.Getenv("TMP")} {
		if candidate != "" {
			untrusted = append(untrusted, candidate)
		}
	}
	for _, folder := range []*windows.KNOWNFOLDERID{
		windows.FOLDERID_Downloads,
		windows.FOLDERID_Desktop,
		windows.FOLDERID_Public,
	} {
		if path, err := windows.KnownFolderPath(folder, 0); err == nil && path != "" {
			untrusted = append(untrusted, path)
		}
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		untrusted = append(untrusted, filepath.Join(home, "Downloads"), filepath.Join(home, "Desktop"))
	}
	for _, base := range untrusted {
		// Reject both the lexical and resolved paths, including junctions
		// beneath an untrusted extraction directory.
		if isSameOrSubdir(filepath.Clean(dir), filepath.Clean(base)) || isSameOrSubdir(clean, normalizePathForCompare(base)) {
			return true
		}
	}
	return false
}

func runUninstallCleanup(quiet bool) error {
	if tunnelInterfaceReady() {
		return errors.New("сначала отключите NetBridge")
	}
	cache, err := os.UserCacheDir()
	if err != nil {
		return err
	}
	work := filepath.Join(cache, "NetBridge")
	if err := restoreSystemProxy(work); err != nil {
		return err
	}
	cleanupTestClients(work)
	root, err := secureProgramDataRoot()
	if err != nil {
		return err
	}
	if _, err := os.Lstat(root); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if windows.GetCurrentProcessToken().IsElevated() {
		return cleanupMachineRuntime()
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	verb, _ := windows.UTF16PtrFromString("runas")
	file, _ := windows.UTF16PtrFromString(exe)
	paramStr := "--cleanup-machine"
	if quiet {
		paramStr += " --quiet"
	}
	params, _ := windows.UTF16PtrFromString(paramStr)
	proc, err := launchTunWorkerProcess(verb, file, params)
	if err != nil {
		if errors.Is(err, windows.ERROR_CANCELLED) {
			return errors.New("подтверждение прав администратора (UAC) отменено; сетевые настройки и файлы NetBridge сохранены для повторной очистки")
		}
		return err
	}
	defer windows.CloseHandle(proc)
	state, err := windows.WaitForSingleObject(proc, 45000)
	if err != nil {
		return err
	}
	if state != windows.WAIT_OBJECT_0 {
		return errors.New("истекло время ожидания очистки TUN")
	}
	var code uint32
	if err := windows.GetExitCodeProcess(proc, &code); err != nil {
		return err
	}
	if code != 0 {
		return errors.New("не удалось завершить очистку TUN")
	}
	clearProxyRecoveryRunOnce()
	return nil
}

func cleanupMachineRuntime() error {
	sa, err := adminOnlyMutexSecurityAttributes()
	if err != nil {
		return err
	}
	name, _ := windows.UTF16PtrFromString(tunWorkerGlobalMutex)
	lock, err := windows.CreateMutex(sa, true, name)
	runtime.KeepAlive(sa)
	if lock != 0 {
		defer windows.CloseHandle(lock)
	}
	if errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		return errors.New("другой процесс NetBridge TUN уже активен в системе")
	}
	if err != nil {
		return err
	}
	if tunnelInterfaceReady() {
		return errors.New("сначала отключите NetBridge")
	}
	root, err := secureProgramDataRoot()
	if err != nil {
		return err
	}
	if _, err := os.Lstat(root); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	runtimeDir, stateDir, logsDir, err := prepareSecureWorkerDirs()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := restoreLegacyDNS(ctx, filepath.Join(stateDir, "legacy-dns.before.json")); err != nil {
		return err
	}
	flushWindowsDNS()
	cleanupStaleTunLogs(logsDir)
	return removeRuntimeFiles(root, runtimeDir, stateDir, logsDir)
}

// Keep unrecognized files and quarantined recovery snapshots for manual review.
func removeRuntimeFiles(root, runtimeDir, stateDir, logsDir string) error {
	if entries, err := os.ReadDir(root); err == nil {
		for _, entry := range entries {
			if !entry.IsDir() || !strings.HasPrefix(entry.Name(), "probe-") {
				continue
			}
			probeDir := filepath.Join(root, entry.Name())
			if reparse, err := isReparsePoint(probeDir); err != nil || reparse {
				continue
			}
			for _, f := range []string{singBoxRuntimeFile, singBox.sidecar, wintun.file} {
				_ = os.Remove(filepath.Join(probeDir, f))
			}
			_ = os.Remove(probeDir)
		}
	}
	for _, path := range []string{
		filepath.Join(runtimeDir, singBoxRuntimeFile), filepath.Join(runtimeDir, singBox.sidecar),
		filepath.Join(runtimeDir, wintun.file), filepath.Join(stateDir, "fakeip-cache.db"), filepath.Join(stateDir, "fakeip.generation"),
		runtimeDir, stateDir, logsDir, root,
	} {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) && !errors.Is(err, windows.ERROR_DIR_NOT_EMPTY) {
			return err
		}
	}
	return nil
}

func printVersion() {
	line := fmt.Sprintf("NetBridge %s (commit %s, built %s)\n", appVersion, appCommit, appDate)
	if h, err := windows.GetStdHandle(windows.STD_OUTPUT_HANDLE); err == nil && h != 0 && h != windows.InvalidHandle {
		if t, err := windows.GetFileType(h); err == nil && t != windows.FILE_TYPE_UNKNOWN {
			fmt.Print(line)
			return
		}
	}
	// GUI subsystem executable invoked directly from an interactive console:
	// attach to parent console so `--version` prints visibly.
	const attachParentProcess = ^uintptr(0)
	if ok, _, _ := procAttachConsole.Call(attachParentProcess); ok != 0 {
		defer procFreeConsole.Call()
		if con, err := os.OpenFile("CONOUT$", os.O_WRONLY, 0); err == nil {
			_, _ = con.WriteString(line)
			_ = con.Close()
			return
		}
	}
	fmt.Print(line)
}
