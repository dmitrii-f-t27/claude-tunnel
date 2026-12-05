//go:build !windows

package ui

import (
	"os/exec"
	"strings"
	"testing"
)

// openURL opens an https URL in the default browser.
func openURL(u string) {
	if strings.HasPrefix(u, "https://") {
		_ = exec.Command("/usr/bin/open", u).Start()
	}
}

// Prompt shows a single-line input dialog using osascript and returns the
// trimmed value and true when confirmed, or ("", false) on cancel/error or
// under go test.
func Prompt(title, message, defaultVal string) (string, bool) {
	if testing.Testing() {
		return "", false
	}
	script := `text returned of (display dialog ` + appleScriptString(message) +
		` with title ` + appleScriptString(title) +
		` default answer ` + appleScriptString(defaultVal) +
		` buttons {"Отмена", "Сохранить"} default button "Сохранить")`
	out, err := exec.Command("/usr/bin/osascript", "-e", script).Output()
	if err != nil {
		return "", false
	}
	return strings.TrimSpace(string(out)), true
}

// Alert shows a modal message and waits until the user closes it. It
// needs no menu and no admin rights.
func Alert(message string) {
	script := `display alert "Claude Tunnel" message ` + appleScriptString(message) +
		` as critical buttons {"OK"} default button "OK"`
	_ = exec.Command("/usr/bin/osascript", "-e", script).Run()
}

// Notice is Alert for an informational message: the same dialog without
// the critical mark.
func Notice(message string) {
	script := `display alert "Claude Tunnel" message ` + appleScriptString(message) +
		` as informational buttons {"OK"} default button "OK"`
	_ = exec.Command("/usr/bin/osascript", "-e", script).Run()
}
