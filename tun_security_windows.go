// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

const maxComponentSize = 100 << 20

type verifiedBinary struct {
	name     string
	destName string
	digest   string
}

func (b verifiedBinary) stagedName() string {
	if b.destName != "" {
		return b.destName
	}
	return b.name
}

func tunPipeSecurityAttributes() (*windows.SecurityAttributes, error) {
	return tunPipeSecurityAttributesForElevation(false)
}

// tunPipeSecurityAttributesForElevation builds a protected DACL for the TUN
// control pipe. When launching an elevated worker ("runas"), access is granted
// exclusively to LocalSystem and Built-in Administrators so unelevated
// same-user processes cannot squat the pipe during the UAC prompt window.
func tunPipeSecurityAttributesForElevation(elevatedClientOnly bool) (*windows.SecurityAttributes, error) {
	var sddl string
	if elevatedClientOnly {
		sddl = "D:P(A;;GA;;;SY)(A;;GA;;;BA)"
	} else {
		token := windows.GetCurrentProcessToken()
		user, err := token.GetTokenUser()
		if err != nil {
			return nil, fmt.Errorf("не удалось получить SID текущего пользователя: %w", err)
		}
		sddl = fmt.Sprintf("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;%s)", user.User.Sid.String())
	}
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return nil, fmt.Errorf("не удалось создать ACL канала TUN: %w", err)
	}
	return &windows.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		SecurityDescriptor: sd,
	}, nil
}

func adminOnlyMutexSecurityAttributes() (*windows.SecurityAttributes, error) {
	sd, _, _, err := adminOnlySecurityDescriptor(false)
	if err != nil {
		return nil, err
	}
	return &windows.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		SecurityDescriptor: sd,
	}, nil
}

// sanitizedSystemEnv builds a minimal system-only environment block so elevated
// child processes never inherit attacker-writable HKCU\Environment variables
// (such as .NET CLR profiler hooks or user-controlled PATH/TEMP entries).
func sanitizedSystemEnv(extra ...string) ([]string, error) {
	systemDir, err := windows.GetSystemDirectory()
	if err != nil {
		return nil, err
	}
	systemDir = filepath.Clean(systemDir)
	systemRoot := filepath.Dir(systemDir)
	systemDrive := filepath.VolumeName(systemRoot)
	if systemDrive == "" {
		systemDrive = "C:"
	}
	tempDir := filepath.Join(systemRoot, "Temp")
	env := []string{
		"SystemRoot=" + systemRoot,
		"WINDIR=" + systemRoot,
		"SystemDrive=" + systemDrive,
		"ComSpec=" + filepath.Join(systemDir, "cmd.exe"),
		"PATHEXT=.COM;.EXE",
		"PATH=" + systemDir + ";" + filepath.Join(systemDir, "WindowsPowerShell", "v1.0"),
		"TEMP=" + tempDir,
		"TMP=" + tempDir,
	}
	return append(env, extra...), nil
}

// startManagedProcess starts cmd inside a KILL_ON_JOB_CLOSE Job Object and,
// when hardenElevated is true in an elevated context, replaces the child
// process DACL with an Admin+SYSTEM-only protected DACL.
func startManagedProcess(cmd *exec.Cmd, hardenElevated bool) (windows.Handle, error) {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return 0, err
	}
	limit := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{}
	limit.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if _, err := windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&limit)), uint32(unsafe.Sizeof(limit))); err != nil {
		windows.CloseHandle(job)
		return 0, err
	}
	if err := cmd.Start(); err != nil {
		windows.CloseHandle(job)
		return 0, err
	}
	pid := uint32(cmd.Process.Pid)
	child, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, pid)
	if err == nil {
		err = windows.AssignProcessToJobObject(job, child)
		windows.CloseHandle(child)
	}
	if err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		windows.CloseHandle(job)
		return 0, err
	}
	if hardenElevated {
		if err := hardenElevatedChildProcess(pid); err != nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			windows.CloseHandle(job)
			return 0, fmt.Errorf("не удалось ограничить права дочернего процесса: %w", err)
		}
	}
	return job, nil
}

func safeRemoveSubtree(rootDir, relName string) error {
	if rootDir == "" || relName == "" {
		return nil
	}
	if !filepath.IsLocal(relName) {
		return errors.New("недопустимый относительный путь")
	}
	if err := validateLocalToolsDir(rootDir); err != nil {
		return err
	}
	root, err := os.OpenRoot(rootDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	defer root.Close()
	if info, err := root.Lstat(relName); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	} else if info.Mode()&os.ModeSymlink != 0 {
		return root.Remove(relName)
	}
	if reparse, err := isReparsePoint(filepath.Join(rootDir, relName)); err == nil && reparse {
		return root.Remove(relName)
	}
	return root.RemoveAll(relName)
}

func safeRemoveFile(path string) error {
	clean := filepath.Clean(path)
	dir, base := filepath.Dir(clean), filepath.Base(clean)
	if err := validateLocalToolsDir(dir); err != nil {
		return err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	defer root.Close()
	if err := root.Remove(base); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func safeQuarantineSnapshot(path string) error {
	clean := filepath.Clean(path)
	dir, base := filepath.Dir(clean), filepath.Base(clean)
	if err := validateLocalToolsDir(dir); err != nil {
		return err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	defer root.Close()
	return root.Rename(base, base+".corrupt-"+rand.Text())
}

// validateLocalToolsDir ensures that the tools directory passed across the
// Medium->High IPC trust boundary is a local drive path (never UNC/SMB or
// device path). The actual open additionally forbids reparses on any component.
func validateLocalToolsDir(dir string) error {
	if dir == "" {
		return nil
	}
	if strings.HasPrefix(dir, `\\`) || strings.HasPrefix(dir, "//") {
		return errors.New("недопустимый сетевой или системный путь к каталогу компонентов")
	}
	clean := filepath.Clean(dir)
	if len(clean) < 3 || clean[1] != ':' || (clean[2] != '\\' && clean[2] != '/') {
		return errors.New("каталог компонентов должен быть локальным абсолютным путём")
	}
	drive := clean[0]
	if !((drive >= 'A' && drive <= 'Z') || (drive >= 'a' && drive <= 'z')) {
		return errors.New("недопустимый диск каталога компонентов")
	}
	if strings.Contains(clean[3:], ":") || strings.ContainsRune(clean, 0) || !filepath.IsLocal(clean[3:]) {
		return errors.New("недопустимый путь к каталогу компонентов")
	}
	root, _ := windows.UTF16PtrFromString(clean[:3])
	switch windows.GetDriveType(root) {
	case windows.DRIVE_FIXED, windows.DRIVE_REMOVABLE, windows.DRIVE_RAMDISK:
	default:
		return errors.New("компоненты должны находиться на локальном диске")
	}
	cur := clean[:3]
	for _, name := range strings.Split(clean[3:], `\`) {
		if strings.TrimRight(name, ". ") != name {
			return errors.New("недопустимое имя каталога компонентов")
		}
		cur = filepath.Join(cur, name)
		if reparse, err := isReparsePoint(cur); err != nil {
			return err
		} else if reparse {
			return errors.New("путь к компонентам не может содержать символическую ссылку")
		}
	}
	return nil
}

func processImagePath(pid uint32) (string, error) {
	handle, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return "", err
	}
	defer windows.CloseHandle(handle)
	buf := make([]uint16, 512)
	for {
		size := uint32(len(buf))
		err := windows.QueryFullProcessImageName(handle, 0, &buf[0], &size)
		if err == nil {
			return windows.UTF16ToString(buf[:size]), nil
		}
		if !errors.Is(err, windows.ERROR_INSUFFICIENT_BUFFER) || len(buf) >= 32768 {
			return "", err
		}
		buf = make([]uint16, len(buf)*2)
	}
}

func verifyPeerExecutable(pid uint32, expectedPath string) error {
	if pid == 0 {
		return errors.New("неизвестный PID процесса канала TUN")
	}
	actual, err := processImagePath(pid)
	if err != nil {
		return fmt.Errorf("не удалось проверить образ процесса канала TUN: %w", err)
	}
	if strings.EqualFold(filepath.Clean(actual), filepath.Clean(expectedPath)) {
		return nil
	}
	actualReal, err1 := filepath.EvalSymlinks(actual)
	expectedReal, err2 := filepath.EvalSymlinks(expectedPath)
	if err1 == nil && err2 == nil && strings.EqualFold(filepath.Clean(actualReal), filepath.Clean(expectedReal)) {
		return nil
	}
	return errors.New("процесс канала TUN не совпадает с исполняемым файлом NetBridge")
}

func isReparsePoint(path string) (bool, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return false, err
	}
	attrs, err := windows.GetFileAttributes(p)
	if err != nil {
		if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
			return false, nil
		}
		return false, err
	}
	return attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0, nil
}

func isRegularNonReparse(path string) (bool, error) {
	reparse, err := isReparsePoint(path)
	if err != nil || reparse {
		return false, err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return false, err
	}
	return info.Mode().IsRegular(), nil
}

func secureProgramDataRoot() (string, error) {
	base, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, 0)
	if err != nil {
		return "", fmt.Errorf("не удалось определить системный каталог ProgramData: %w", err)
	}
	if base == "" || !filepath.IsAbs(base) || strings.HasPrefix(base, `\\`) {
		return "", errors.New("неверный путь к системному каталогу ProgramData")
	}
	return filepath.Join(base, "NetBridge"), nil
}

func adminOnlySecurityDescriptor(forDir bool) (*windows.SECURITY_DESCRIPTOR, *windows.ACL, *windows.SID, error) {
	// Explicit owner BA + Protected DACL: LocalSystem and Built-in Administrators
	// have Full Control; inheritance is stripped so standard users cannot write
	// or plant DLLs, even when GPO "Object creator" default owner is active.
	sddl := "O:BAD:P(A;;GA;;;SY)(A;;GA;;;BA)"
	if forDir {
		sddl = "O:BAD:P(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)"
	}
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return nil, nil, nil, err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return nil, nil, nil, err
	}
	adminSID, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return nil, nil, nil, err
	}
	return sd, dacl, adminSID, nil
}

func setAdminOnlyHandleACL(handle windows.Handle, forDir bool) error {
	sd, dacl, adminSID, err := adminOnlySecurityDescriptor(forDir)
	if err != nil {
		return err
	}
	secInfo := windows.SECURITY_INFORMATION(windows.OWNER_SECURITY_INFORMATION |
		windows.DACL_SECURITY_INFORMATION | windows.PROTECTED_DACL_SECURITY_INFORMATION)
	err = windows.SetSecurityInfo(handle, windows.SE_FILE_OBJECT, secInfo, adminSID, nil, dacl, nil)
	runtime.KeepAlive(sd)
	return err
}

// hardenElevatedChildProcess replaces the child process DACL with an Admin+SYSTEM-only
// protected DACL when running elevated so unelevated processes of the same user cannot
// open it with PROCESS_TERMINATE.
func hardenElevatedChildProcess(pid uint32) error {
	if !windows.GetCurrentProcessToken().IsElevated() {
		return nil
	}
	sd, dacl, _, err := adminOnlySecurityDescriptor(false)
	if err != nil {
		return err
	}
	defer runtime.KeepAlive(sd)
	return setProcessDACL(pid, dacl)
}

func setProcessDACL(pid uint32, dacl *windows.ACL) error {
	handle, err := windows.OpenProcess(windows.WRITE_DAC, false, pid)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(handle)
	return windows.SetSecurityInfo(handle, windows.SE_KERNEL_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil, nil, dacl, nil)
}

func isTrustedAdminOwner(handle windows.Handle) (bool, error) {
	sd, err := windows.GetSecurityInfo(handle, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return false, err
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil {
		return false, err
	}
	adminSID, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return false, err
	}
	systemSID, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		return false, err
	}
	return owner.Equals(adminSID) || owner.Equals(systemSID), nil
}

func ensureAdminOnlyDir(dir string) error {
	clean := filepath.Clean(dir)
	p, err := windows.UTF16PtrFromString(clean)
	if err != nil {
		return err
	}
	sd, dacl, adminSID, err := adminOnlySecurityDescriptor(true)
	if err != nil {
		return fmt.Errorf("не удалось создать ACL для %s: %w", clean, err)
	}
	sa := &windows.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		SecurityDescriptor: sd,
	}
	err = windows.CreateDirectory(p, sa)
	runtime.KeepAlive(sa)
	if err != nil && !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		return fmt.Errorf("не удалось создать защищённый каталог %s: %w", clean, err)
	}

	openDir := func(access uint32) (windows.Handle, error) {
		return windows.CreateFile(
			p, access,
			windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
			nil, windows.OPEN_EXISTING,
			windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0,
		)
	}

	// Open the directory handle directly without following reparse points and
	// apply OWNER + PROTECTED DACL to the verified handle (no path TOCTOU).
	desired := uint32(windows.FILE_READ_ATTRIBUTES | windows.READ_CONTROL | windows.WRITE_DAC | windows.WRITE_OWNER)
	handle, err := openDir(desired)
	if err != nil {
		return fmt.Errorf("не удалось открыть защищённый каталог %s: %w", clean, err)
	}
	defer windows.CloseHandle(handle)

	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(handle, &info); err != nil {
		return fmt.Errorf("не удалось проверить свойства каталога %s: %w", clean, err)
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return fmt.Errorf("защищённый каталог %s является символической ссылкой", clean)
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
		return fmt.Errorf("путь %s не является каталогом", clean)
	}
	// Changing a DACL cannot revoke already-open handles. Never adopt a
	// pre-existing user-owned directory into the elevated runtime.
	if trusted, err := isTrustedAdminOwner(handle); err != nil {
		return err
	} else if !trusted {
		return fmt.Errorf("недоверенный владелец каталога %s, требуется проверка администратором", clean)
	}
	secInfo := windows.SECURITY_INFORMATION(windows.OWNER_SECURITY_INFORMATION |
		windows.DACL_SECURITY_INFORMATION | windows.PROTECTED_DACL_SECURITY_INFORMATION)
	if err := windows.SetSecurityInfo(handle, windows.SE_FILE_OBJECT, secInfo, adminSID, nil, dacl, nil); err != nil {
		return fmt.Errorf("не удалось применить права доступа к %s: %w", clean, err)
	}
	return nil
}

func prepareSecureWorkerDirs() (runtimeDir, stateDir, logsDir string, err error) {
	root, err := secureProgramDataRoot()
	if err != nil {
		return "", "", "", err
	}
	if err := ensureAdminOnlyDir(root); err != nil {
		return "", "", "", err
	}
	runtimeDir = filepath.Join(root, "runtime")
	stateDir = filepath.Join(root, "state")
	logsDir = filepath.Join(root, "logs")
	for _, dir := range []string{runtimeDir, stateDir} {
		if err := ensureAdminOnlyDir(dir); err != nil {
			return "", "", "", err
		}
	}
	// Do not recreate the obsolete logs directory; secure it only if a legacy install left it behind.
	if _, statErr := os.Lstat(logsDir); statErr == nil {
		if err := ensureAdminOnlyDir(logsDir); err != nil {
			return "", "", "", err
		}
	}
	return runtimeDir, stateDir, logsDir, nil
}

func newProbeDirectory() (string, error) {
	if !windows.GetCurrentProcessToken().IsElevated() {
		return os.MkdirTemp("", "netbridge-probe-*")
	}
	root, err := secureProgramDataRoot()
	if err != nil {
		return "", err
	}
	if err := ensureAdminOnlyDir(root); err != nil {
		return "", err
	}
	dir := filepath.Join(root, "probe-"+rand.Text())
	if err := ensureAdminOnlyDir(dir); err != nil {
		return "", err
	}
	return dir, nil
}

func readRegularFileSafe(path string, maxBytes int64) ([]byte, error) {
	return readAdminRegularFileSafe(path, maxBytes, false)
}

func readAdminRegularFileSafe(path string, maxBytes int64, requireAdminOwner bool) ([]byte, error) {
	p, err := windows.UTF16PtrFromString(filepath.Clean(path))
	if err != nil {
		return nil, err
	}
	access := uint32(windows.GENERIC_READ)
	if requireAdminOwner {
		access |= windows.READ_CONTROL
	}
	handle, err := windows.CreateFile(
		p,
		access,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
			return nil, os.ErrNotExist
		}
		return nil, err
	}
	return readRegularHandle(handle, path, maxBytes, requireAdminOwner)
}

var errInvalidSnapshotFile = errors.New("недопустимый файл")

func readRegularHandle(handle windows.Handle, path string, maxBytes int64, requireAdminOwner bool) ([]byte, error) {
	file := os.NewFile(uintptr(handle), path)
	defer file.Close()
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(handle, &info); err != nil {
		return nil, err
	}
	if info.FileAttributes&(windows.FILE_ATTRIBUTE_DIRECTORY|windows.FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
		return nil, fmt.Errorf("%w: %s не является обычным файлом", errInvalidSnapshotFile, filepath.Base(path))
	}
	if info.NumberOfLinks != 1 {
		return nil, fmt.Errorf("%w: %s имеет жёсткие ссылки", errInvalidSnapshotFile, filepath.Base(path))
	}
	if requireAdminOwner {
		trusted, err := isTrustedAdminOwner(handle)
		if err != nil {
			return nil, err
		}
		if !trusted {
			return nil, fmt.Errorf("%w: недоверенный владелец файла %s", errInvalidSnapshotFile, filepath.Base(path))
		}
	}
	size := uint64(info.FileSizeHigh)<<32 | uint64(info.FileSizeLow)
	if maxBytes < 0 || size > uint64(maxBytes) {
		return nil, fmt.Errorf("%w: %s превышает допустимый размер", errInvalidSnapshotFile, filepath.Base(path))
	}
	data := make([]byte, int(size))
	if _, err := io.ReadFull(file, data); err != nil {
		return nil, err
	}
	return data, nil
}

func writeFileAtomicSafe(path string, data []byte, enforceAdminACL bool) error {
	clean := filepath.Clean(path)
	dir := filepath.Dir(clean)
	if reparse, err := isReparsePoint(clean); err != nil {
		return err
	} else if reparse {
		if err := os.Remove(clean); err != nil {
			return fmt.Errorf("не удалось удалить символическую ссылку %s: %w", filepath.Base(clean), err)
		}
	}
	var sa *windows.SecurityAttributes
	access := uint32(windows.GENERIC_WRITE)
	if enforceAdminACL {
		sd, _, _, err := adminOnlySecurityDescriptor(false)
		if err != nil {
			return err
		}
		sa = &windows.SecurityAttributes{
			Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
			SecurityDescriptor: sd,
		}
		access |= windows.READ_CONTROL | windows.WRITE_DAC | windows.WRITE_OWNER
	}
	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return err
	}
	tempPath := filepath.Join(dir, ".stage-"+hex.EncodeToString(rnd[:])+".tmp")
	tp, err := windows.UTF16PtrFromString(tempPath)
	if err != nil {
		return err
	}
	handle, err := windows.CreateFile(
		tp,
		access,
		0,
		sa,
		windows.CREATE_NEW,
		windows.FILE_ATTRIBUTE_NORMAL,
		0,
	)
	runtime.KeepAlive(sa)
	if err != nil {
		return err
	}
	file := os.NewFile(uintptr(handle), tempPath)
	_, writeErr := file.Write(data)
	var aclErr error
	if writeErr == nil && enforceAdminACL {
		aclErr = setAdminOnlyHandleACL(handle, false)
	}
	syncErr := file.Sync()
	closeErr := file.Close()
	if err := errors.Join(writeErr, aclErr, syncErr, closeErr); err != nil {
		_ = os.Remove(tempPath)
		return err
	}
	dp, err := windows.UTF16PtrFromString(clean)
	if err != nil {
		_ = os.Remove(tempPath)
		return err
	}
	if err := windows.MoveFileEx(tp, dp, windows.MOVEFILE_REPLACE_EXISTING); err != nil {
		_ = os.Remove(tempPath)
		return err
	}
	return nil
}

// verifyStagedBinary verifies an existing file inside runtimeDir strictly on an
// open handle with FILE_SHARE_READ only (rejecting pre-opened write/delete handles),
// NumberOfLinks == 1 (rejecting hardlinks), no reparse point, trusted owner and
// Admin-only DACL (when enforceAdminACL is true), and matching SHA-256.
func verifyStagedBinary(path, expectedDigest string, enforceAdminACL bool) error {
	p, err := windows.UTF16PtrFromString(filepath.Clean(path))
	if err != nil {
		return err
	}
	access := uint32(windows.GENERIC_READ)
	if enforceAdminACL {
		access |= windows.READ_CONTROL | windows.WRITE_DAC | windows.WRITE_OWNER
	}
	handle, err := windows.CreateFile(
		p,
		access,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		return err
	}
	file := os.NewFile(uintptr(handle), path)
	defer file.Close()

	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(handle, &info); err != nil {
		return err
	}
	if info.FileAttributes&(windows.FILE_ATTRIBUTE_DIRECTORY|windows.FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
		return fmt.Errorf("файл %s не является обычным файлом", filepath.Base(path))
	}
	if info.NumberOfLinks != 1 {
		return fmt.Errorf("файл %s имеет жёсткие ссылки", filepath.Base(path))
	}
	if enforceAdminACL {
		trusted, err := isTrustedAdminOwner(handle)
		if err != nil || !trusted {
			return fmt.Errorf("недоверенный владелец файла %s", filepath.Base(path))
		}
		if err := setAdminOnlyHandleACL(handle, false); err != nil {
			return err
		}
	}
	hash := sha256.New()
	n, err := io.Copy(hash, io.LimitReader(file, maxComponentSize+1))
	if err != nil {
		return err
	}
	if n > maxComponentSize {
		return fmt.Errorf("файл %s превышает допустимый размер", filepath.Base(path))
	}
	if !strings.EqualFold(fmt.Sprintf("%x", hash.Sum(nil)), expectedDigest) {
		return fmt.Errorf("файл %s не прошёл проверку SHA-256", filepath.Base(path))
	}
	return nil
}

func readVerifiedBytes(path, expectedDigest string) ([]byte, error) {
	// Bind resolution to a local volume and reject junctions in the same
	// operation as the open, including ancestors that changed after validation.
	path = filepath.Clean(path)
	if err := validateLocalToolsDir(filepath.Dir(path)); err != nil {
		return nil, err
	}
	volume, err := windows.UTF16PtrFromString(path[:3])
	if err != nil {
		return nil, err
	}
	root, err := windows.CreateFile(volume, windows.FILE_TRAVERSE, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(root)
	relative, err := windows.NewNTUnicodeString(path[3:])
	if err != nil {
		return nil, err
	}
	attrs := windows.OBJECT_ATTRIBUTES{
		RootDirectory: root, ObjectName: relative, Attributes: windows.OBJ_CASE_INSENSITIVE | windows.OBJ_DONT_REPARSE,
	}
	attrs.Length = uint32(unsafe.Sizeof(attrs))
	var h windows.Handle
	if err := windows.NtCreateFile(&h, windows.FILE_GENERIC_READ, &attrs, &windows.IO_STATUS_BLOCK{}, nil,
		windows.FILE_ATTRIBUTE_NORMAL, windows.FILE_SHARE_READ, windows.FILE_OPEN,
		windows.FILE_NON_DIRECTORY_FILE|windows.FILE_SYNCHRONOUS_IO_NONALERT, 0, 0); err != nil {
		return nil, fmt.Errorf("не удалось открыть компонент %s: %w", filepath.Base(path), err)
	}
	data, err := readRegularHandle(h, path, maxComponentSize, false)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(data)
	if !strings.EqualFold(fmt.Sprintf("%x", sum), expectedDigest) {
		return nil, fmt.Errorf("файл %s не прошёл проверку SHA-256", filepath.Base(path))
	}
	return data, nil
}

func removeExtraneousEntries(dir string, allowed map[string]bool) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		name := entry.Name()
		if allowed[strings.ToLower(name)] {
			continue
		}
		target := filepath.Join(dir, name)
		// Never recurse into a junction/symlink: remove the reparse point itself.
		if reparse, err := isReparsePoint(target); err == nil && reparse {
			if err := os.Remove(target); err != nil {
				return fmt.Errorf("не удалось удалить символическую ссылку %s из runtime-каталога: %w", name, err)
			}
			continue
		}
		if err := os.RemoveAll(target); err != nil {
			return fmt.Errorf("не удалось удалить посторонний файл %s из runtime-каталога: %w", name, err)
		}
	}
	return nil
}

// stageVerifiedBinaries copies required runtime binaries into a staging directory
// after reading each file into memory and verifying its SHA-256. Any extraneous
// files (such as planted DLLs), hardlinks, or pre-opened files are purged/replaced.
func stageVerifiedBinaries(sourceDir, runtimeDir string, files []verifiedBinary) error {
	return stageVerifiedBinariesWithACL(sourceDir, runtimeDir, files, false)
}

// stageVerifiedFileStreaming opens sourcePath without following reparse points
// (NtCreateFile + OBJ_DONT_REPARSE + FILE_SHARE_READ), streams it in 64 KiB
// chunks into a locked temp file inside runtimeDir while computing SHA-256,
// verifies the digest, fsyncs, and atomically replaces destPath. This eliminates
// 40-100 MiB heap allocations per staged binary without weakening TOCTOU checks.
func stageVerifiedFileStreaming(sourcePath, destPath, expectedDigest string, enforceAdminACL bool) error {
	sourcePath = filepath.Clean(sourcePath)
	if err := validateLocalToolsDir(filepath.Dir(sourcePath)); err != nil {
		return err
	}
	volume, err := windows.UTF16PtrFromString(sourcePath[:3])
	if err != nil {
		return err
	}
	root, err := windows.CreateFile(volume, windows.FILE_TRAVERSE, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(root)
	relative, err := windows.NewNTUnicodeString(sourcePath[3:])
	if err != nil {
		return err
	}
	attrs := windows.OBJECT_ATTRIBUTES{
		RootDirectory: root, ObjectName: relative, Attributes: windows.OBJ_CASE_INSENSITIVE | windows.OBJ_DONT_REPARSE,
	}
	attrs.Length = uint32(unsafe.Sizeof(attrs))
	var srcHandle windows.Handle
	if err := windows.NtCreateFile(&srcHandle, windows.FILE_GENERIC_READ, &attrs, &windows.IO_STATUS_BLOCK{}, nil,
		windows.FILE_ATTRIBUTE_NORMAL, windows.FILE_SHARE_READ, windows.FILE_OPEN,
		windows.FILE_NON_DIRECTORY_FILE|windows.FILE_SYNCHRONOUS_IO_NONALERT, 0, 0); err != nil {
		return fmt.Errorf("не удалось открыть компонент %s: %w", filepath.Base(sourcePath), err)
	}
	srcFile := os.NewFile(uintptr(srcHandle), sourcePath)
	defer srcFile.Close()

	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(srcHandle, &info); err != nil {
		return err
	}
	if info.FileAttributes&(windows.FILE_ATTRIBUTE_DIRECTORY|windows.FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
		return fmt.Errorf("файл %s не является обычным файлом", filepath.Base(sourcePath))
	}
	if info.NumberOfLinks != 1 {
		return fmt.Errorf("файл %s имеет жёсткие ссылки", filepath.Base(sourcePath))
	}

	destDir := filepath.Dir(destPath)
	var suffix [12]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		return err
	}
	tempPath := filepath.Join(destDir, ".nb-stage-"+hex.EncodeToString(suffix[:])+".tmp")
	tp, err := windows.UTF16PtrFromString(tempPath)
	if err != nil {
		return err
	}
	var sa *windows.SecurityAttributes
	if enforceAdminACL {
		sd, _, _, err := adminOnlySecurityDescriptor(false)
		if err != nil {
			return err
		}
		sa = &windows.SecurityAttributes{
			Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
			SecurityDescriptor: sd,
		}
	}
	dstHandle, err := windows.CreateFile(
		tp,
		windows.GENERIC_WRITE|windows.WRITE_DAC|windows.WRITE_OWNER,
		0,
		sa,
		windows.CREATE_NEW,
		windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	runtime.KeepAlive(sa)
	if err != nil {
		return err
	}
	dstFile := os.NewFile(uintptr(dstHandle), tempPath)
	cleanupTemp := true
	defer func() {
		if dstFile != nil {
			_ = dstFile.Close()
		}
		if cleanupTemp {
			_ = os.Remove(tempPath)
		}
	}()
	if enforceAdminACL {
		if err := setAdminOnlyHandleACL(dstHandle, false); err != nil {
			return err
		}
	}

	hash := sha256.New()
	buf := make([]byte, 64<<10)
	written, copyErr := io.CopyBuffer(io.MultiWriter(dstFile, hash), io.LimitReader(srcFile, maxComponentSize+1), buf)
	if copyErr != nil {
		return copyErr
	}
	if written > maxComponentSize {
		return fmt.Errorf("файл %s превышает допустимый размер", filepath.Base(sourcePath))
	}
	if !strings.EqualFold(fmt.Sprintf("%x", hash.Sum(nil)), expectedDigest) {
		return fmt.Errorf("файл %s не прошёл проверку SHA-256", filepath.Base(sourcePath))
	}
	syncErr := dstFile.Sync()
	closeErr := dstFile.Close()
	dstFile = nil
	if err := errors.Join(syncErr, closeErr); err != nil {
		return err
	}
	dp, err := windows.UTF16PtrFromString(destPath)
	if err != nil {
		return err
	}
	if err := windows.MoveFileEx(tp, dp, windows.MOVEFILE_REPLACE_EXISTING); err != nil {
		return err
	}
	cleanupTemp = false
	return nil
}

func stageVerifiedBinariesWithACL(sourceDir, runtimeDir string, files []verifiedBinary, enforceAdminACL bool) error {
	reparse, err := isReparsePoint(runtimeDir)
	if err != nil {
		return err
	}
	if reparse {
		return errors.New("runtime-каталог является символической ссылкой")
	}
	allowed := make(map[string]bool, len(files))
	for _, f := range files {
		allowed[strings.ToLower(f.stagedName())] = true
	}
	if err := removeExtraneousEntries(runtimeDir, allowed); err != nil {
		return err
	}
	for _, f := range files {
		staged := f.stagedName()
		dest := filepath.Join(runtimeDir, staged)
		if verifyStagedBinary(dest, f.digest, enforceAdminACL) == nil {
			continue
		}
		if sourceDir == "" {
			return fmt.Errorf("компонент %s не найден или повреждён в защищённом каталоге", staged)
		}
		if err := stageVerifiedFileStreaming(filepath.Join(sourceDir, f.name), dest, f.digest, enforceAdminACL); err != nil {
			return err
		}
		if err := verifyStagedBinary(dest, f.digest, enforceAdminACL); err != nil {
			return err
		}
	}
	return removeExtraneousEntries(runtimeDir, allowed)
}

func cleanupStaleTunLogs(dir string) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if strings.HasPrefix(name, "tun-") && strings.HasSuffix(name, ".log") {
			_ = os.Remove(filepath.Join(dir, name))
		}
	}
}
