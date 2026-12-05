//go:build windows

package ui

import (
	"os/exec"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/windows"
)

// openURL opens an https URL in the default browser.
func openURL(u string) {
	if !strings.HasPrefix(u, "https://") {
		return
	}
	cmd := exec.Command("rundll32.exe", "url.dll,FileProtocolHandler", u)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	_ = cmd.Start()
}

// Prompt is not used on the Windows client; returns ("", false).
func Prompt(title, message, defaultVal string) (string, bool) {
	_, _, _ = title, message, defaultVal
	return "", false
}

// Alert shows a modal Win32 error dialog and waits until the user closes it.
func Alert(message string) {
	if testing.Testing() {
		return
	}
	showMessageBox(message, windows.MB_OK|windows.MB_ICONERROR|windows.MB_SETFOREGROUND)
}

// Notice shows an informational Win32 dialog and waits until the user closes it.
func Notice(message string) {
	if testing.Testing() {
		return
	}
	showMessageBox(message, windows.MB_OK|windows.MB_ICONINFORMATION|windows.MB_SETFOREGROUND)
}

func showMessageBox(message string, flags uint32) {
	titlePtr, err := windows.UTF16PtrFromString("Claude Tunnel")
	if err != nil {
		return
	}
	msgPtr, err := windows.UTF16PtrFromString(message)
	if err != nil {
		return
	}
	_, _ = windows.MessageBox(0, msgPtr, titlePtr, flags)
}
