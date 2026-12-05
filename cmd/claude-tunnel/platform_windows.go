//go:build windows

package main

import (
	"errors"
	"fmt"
	"log"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"claude-tunnel/internal/sysconf"
)

const (
	cfUnicodeText = 13
	gmemMoveable  = 0x0002
)

var (
	user32                         = windows.NewLazySystemDLL("user32.dll")
	kernel32                       = windows.NewLazySystemDLL("kernel32.dll")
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

func startSleepInhibitor(*log.Logger) func() {
	return func() {}
}
