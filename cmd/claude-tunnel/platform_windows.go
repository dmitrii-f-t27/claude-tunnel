//go:build windows

package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"os"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"claude-tunnel/internal/rules"
	"claude-tunnel/internal/sysconf"
)

const (
	cfUnicodeText            = 13
	gmemMoveable             = 0x0002
	tcpTableOwnerPIDListener = 3
	mibTCPStateListen        = 2
)

var (
	user32                         = windows.NewLazySystemDLL("user32.dll")
	kernel32                       = windows.NewLazySystemDLL("kernel32.dll")
	iphlpapi                       = windows.NewLazySystemDLL("iphlpapi.dll")
	procOpenClipboard              = user32.NewProc("OpenClipboard")
	procCloseClipboard             = user32.NewProc("CloseClipboard")
	procEmptyClipboard             = user32.NewProc("EmptyClipboard")
	procSetClipboardData           = user32.NewProc("SetClipboardData")
	procIsClipboardFormatAvailable = user32.NewProc("IsClipboardFormatAvailable")
	procGetClipboardData           = user32.NewProc("GetClipboardData")
	procGlobalAlloc                = kernel32.NewProc("GlobalAlloc")
	procGlobalFree                 = kernel32.NewProc("GlobalFree")
	procGlobalLock                 = kernel32.NewProc("GlobalLock")
	procGlobalUnlock               = kernel32.NewProc("GlobalUnlock")
	procGlobalSize                 = kernel32.NewProc("GlobalSize")
	procRtlMoveMemory              = kernel32.NewProc("RtlMoveMemory")
	procGetExtendedTcpTable        = iphlpapi.NewProc("GetExtendedTcpTable")
)

func unloadServerAgent() error {
	return errors.New("server: launchd not supported on Windows")
}

func pbcopy(text string) error {
	winText := strings.ReplaceAll(strings.ReplaceAll(text, "\r\n", "\n"), "\n", "\r\n")
	u16, err := windows.UTF16FromString(winText)
	if err != nil {
		return err
	}
	size := uintptr(len(u16) * 2)
	hMem, _, allocErr := procGlobalAlloc.Call(gmemMoveable, size)
	if hMem == 0 {
		return allocErr
	}
	ptr, _, lockErr := procGlobalLock.Call(hMem)
	if ptr == 0 {
		_, _, _ = procGlobalFree.Call(hMem)
		return lockErr
	}
	_, _, _ = procRtlMoveMemory.Call(ptr, uintptr(unsafe.Pointer(&u16[0])), size)
	_, _, _ = procGlobalUnlock.Call(hMem)

	ok, _, openErr := procOpenClipboard.Call(0)
	if ok == 0 {
		_, _, _ = procGlobalFree.Call(hMem)
		return openErr
	}
	defer procCloseClipboard.Call()

	_, _, _ = procEmptyClipboard.Call()
	res, _, setErr := procSetClipboardData.Call(cfUnicodeText, hMem)
	if res == 0 {
		_, _, _ = procGlobalFree.Call(hMem)
		return setErr
	}
	return nil
}

func pbpaste() (string, error) {
	avail, _, _ := procIsClipboardFormatAvailable.Call(cfUnicodeText)
	if avail == 0 {
		return "", nil
	}
	ok, _, openErr := procOpenClipboard.Call(0)
	if ok == 0 {
		return "", openErr
	}
	defer procCloseClipboard.Call()

	hMem, _, getErr := procGetClipboardData.Call(cfUnicodeText)
	if hMem == 0 {
		return "", getErr
	}
	sz, _, _ := procGlobalSize.Call(hMem)
	if sz == 0 {
		return "", nil
	}
	const maxClipboardBytes = 1 << 20
	if sz > maxClipboardBytes {
		return "", errors.New("clipboard content exceeds 1 MiB")
	}
	nWords := sz / 2
	if nWords == 0 {
		return "", nil
	}
	copyBytes := nWords * 2

	ptr, _, lockErr := procGlobalLock.Call(hMem)
	if ptr == 0 {
		return "", lockErr
	}
	defer procGlobalUnlock.Call(hMem)

	buf := make([]uint16, nWords)
	_, _, _ = procRtlMoveMemory.Call(uintptr(unsafe.Pointer(&buf[0])), ptr, copyBytes)
	return strings.ReplaceAll(windows.UTF16ToString(buf), "\r\n", "\n"), nil
}

func macOSVersion() string {
	k, err := registry.OpenKey(
		registry.LOCAL_MACHINE,
		`SOFTWARE\Microsoft\Windows NT\CurrentVersion`,
		registry.QUERY_VALUE|registry.WOW64_64KEY,
	)
	if err != nil {
		return "Windows"
	}
	defer k.Close()

	maj, _, errMaj := k.GetIntegerValue("CurrentMajorVersionNumber")
	min, _, errMin := k.GetIntegerValue("CurrentMinorVersionNumber")
	build, _, errBuild := k.GetStringValue("CurrentBuildNumber")
	if errBuild != nil || build == "" {
		build, _, errBuild = k.GetStringValue("CurrentBuild")
	}
	if errMaj == nil && errMin == nil && errBuild == nil && build != "" {
		return fmt.Sprintf("Windows %d.%d.%s", maj, min, build)
	}
	if name, _, err := k.GetStringValue("ProductName"); err == nil && name != "" {
		return name
	}
	return "Windows"
}

func protectionInstalled() bool {
	return sysconf.FirewallRulesExist()
}

func findWindowsListenerPIDs(port int) []uint32 {
	var size uint32 = 8192
	var buf []byte
	for attempt := 0; attempt < 4; attempt++ {
		buf = make([]byte, size)
		ret, _, _ := procGetExtendedTcpTable.Call(
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(unsafe.Pointer(&size)),
			0,
			uintptr(windows.AF_INET),
			uintptr(tcpTableOwnerPIDListener),
			0,
		)
		if ret == 0 {
			break
		}
		if ret == uintptr(windows.ERROR_INSUFFICIENT_BUFFER) && size > 0 && size <= 16<<20 {
			continue
		}
		return nil
	}
	if len(buf) < 4 {
		return nil
	}
	const rowSize = 24
	num := int(binary.LittleEndian.Uint32(buf[:4]))
	if maxRows := (len(buf) - 4) / rowSize; num > maxRows {
		num = maxRows
	}
	var out []uint32
	for i := 0; i < num; i++ {
		off := 4 + i*rowSize
		state := binary.LittleEndian.Uint32(buf[off : off+4])
		if state != mibTCPStateListen {
			continue
		}
		if buf[off+4] != 127 || buf[off+5] != 0 || buf[off+6] != 0 || buf[off+7] != 1 {
			continue
		}
		localPort := int(uint16(buf[off+8])<<8 | uint16(buf[off+9]))
		if localPort != port {
			continue
		}
		if pid := binary.LittleEndian.Uint32(buf[off+20 : off+24]); pid != 0 {
			out = append(out, pid)
		}
	}
	return out
}

func queryWinExePath(pid uint32) (string, error) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return "", err
	}
	defer windows.CloseHandle(h)
	for _, bufLen := range []uint32{1024, 32768} {
		exeBuf := make([]uint16, bufLen)
		n := bufLen
		if err := windows.QueryFullProcessImageName(h, 0, &exeBuf[0], &n); err == nil {
			return windows.UTF16ToString(exeBuf[:n]), nil
		} else if !errors.Is(err, windows.ERROR_INSUFFICIENT_BUFFER) {
			return "", err
		}
	}
	return "", errors.New("exe path too long")
}

func evictOldClient(exe string, force bool, logger *log.Logger) {
	if testing.Testing() {
		return
	}
	_ = exe
	selfPID := uint32(os.Getpid())
	seen := map[uint32]struct{}{}
	var pids []uint32

	addPID := func(pid uint32) {
		if pid == 0 || pid == 4 || pid == selfPID {
			return
		}
		if _, ok := seen[pid]; ok {
			return
		}
		seen[pid] = struct{}{}
		pids = append(pids, pid)
	}

	if snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0); err == nil {
		defer windows.CloseHandle(snap)
		var pe windows.ProcessEntry32
		pe.Size = uint32(unsafe.Sizeof(pe))
		for err = windows.Process32First(snap, &pe); err == nil; err = windows.Process32Next(snap, &pe) {
			if isClientExeNameWindows(windows.UTF16ToString(pe.ExeFile[:])) {
				addPID(pe.ProcessID)
			}
		}
	}

	for _, pid := range findWindowsListenerPIDs(rules.ClientProxyPort) {
		if path, err := queryWinExePath(pid); err == nil && isClientExeNameWindows(path) {
			addPID(pid)
		}
	}

	for _, pid := range pids {
		h, err := windows.OpenProcess(windows.PROCESS_TERMINATE|windows.SYNCHRONIZE, false, pid)
		if err != nil {
			continue
		}
		if logger != nil {
			logger.Printf("client: evicting old pid %d (force=%v)", pid, force)
		}
		_ = windows.TerminateProcess(h, 1)
		_, _ = windows.WaitForSingleObject(h, 2500)
		_ = windows.CloseHandle(h)
	}
}

func cleanupLegacyClientApp(exe, appsDir string, logger *log.Logger) {
	_, _, _ = exe, appsDir, logger
}

func startSleepInhibitor(*log.Logger) func() {
	return func() {}
}
