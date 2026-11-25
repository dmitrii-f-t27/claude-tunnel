// Package ui is the menu-bar interface. It is the only package that
// imports systray. Headless gives the same Handle without a menu: changes
// go to the log.
package ui

import (
	"os/exec"
	"strings"
	"sync"

	"fyne.io/systray"
)

// LoginTitle is the menu item that opens the Tailscale login URL.
const LoginTitle = "Открыть ссылку входа"

// Action is one clickable menu item. Fn runs on its own goroutine.
type Action struct {
	Title  string
	Fn     func()
	Hidden bool // start hidden; see Handle.SetActionVisible
}

// Spec describes a menu: a title, status lines (not clickable), a hidden
// login item, then the actions.
type Spec struct {
	Title   string
	Lines   []string
	Actions []Action
}

// Icon is the menu-bar icon shown next to the title.
type Icon int

const (
	IconNone Icon = iota
	IconCheckTemplate
	IconCheckGreen
)

// Handle updates a running menu. It is safe for concurrent use.
type Handle interface {
	SetIcon(icon Icon)
	SetTitle(text string)
	// SetLine sets status line i; "" hides it.
	SetLine(i int, text string)
	// SetLogin shows the login item for url; "" hides it.
	SetLogin(url string)
	// SetActionVisible shows or hides action i.
	SetActionVisible(i int, visible bool)
}

type tray struct {
	lines   []*systray.MenuItem
	actions []*systray.MenuItem
	login   *systray.MenuItem

	mu             sync.Mutex
	icon           Icon
	title          string
	lineTexts      []string
	url            string
	actionsVisible []bool
}

func (t *tray) SetIcon(icon Icon) {
	t.mu.Lock()
	if icon == t.icon {
		t.mu.Unlock()
		return
	}
	t.icon = icon
	t.mu.Unlock()

	switch icon {
	case IconCheckTemplate:
		b := checkTemplateIconPNG()
		systray.SetTemplateIcon(b, b)
	case IconCheckGreen:
		systray.SetIcon(checkGreenIconPNG())
	default:
		// systray_darwin.go indexes &iconBytes[0]; a single non-image byte
		// avoids a nil/empty slice panic and clears statusItem.button.image.
		systray.SetIcon([]byte{0})
	}
}

func (t *tray) SetTitle(text string) {
	t.mu.Lock()
	if text == t.title {
		t.mu.Unlock()
		return
	}
	t.title = text
	t.mu.Unlock()
	systray.SetTitle(text)
}

func (t *tray) SetLine(i int, text string) {
	t.mu.Lock()
	if i < 0 || i >= len(t.lines) || t.lineTexts[i] == text {
		t.mu.Unlock()
		return
	}
	t.lineTexts[i] = text
	it := t.lines[i]
	t.mu.Unlock()

	if text == "" {
		it.Hide()
		return
	}
	it.SetTitle(text)
	it.Show()
}

func (t *tray) SetActionVisible(i int, visible bool) {
	t.mu.Lock()
	if i < 0 || i >= len(t.actions) || t.actionsVisible[i] == visible {
		t.mu.Unlock()
		return
	}
	t.actionsVisible[i] = visible
	it := t.actions[i]
	t.mu.Unlock()

	if visible {
		it.Show()
	} else {
		it.Hide()
	}
}

func (t *tray) SetLogin(url string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if url == t.url {
		return
	}
	t.url = url
	if url == "" {
		t.login.Hide()
	} else {
		t.login.Show()
	}
}

// openURL opens an https URL in the default browser.
func openURL(u string) {
	if strings.HasPrefix(u, "https://") {
		_ = exec.Command("/usr/bin/open", u).Start()
	}
}

// Run shows the menu and blocks until Quit. It must run on the main
// goroutine. ready gets the Handle once the menu exists; exit runs when
// the menu loop ends.
func Run(spec Spec, ready func(Handle), exit func()) {
	systray.Run(func() {
		systray.SetTitle(spec.Title)
		systray.SetTooltip("Claude Tunnel")
		t := &tray{
			title:          spec.Title,
			lineTexts:      append([]string(nil), spec.Lines...),
			actionsVisible: make([]bool, len(spec.Actions)),
		}
		for _, l := range spec.Lines {
			it := systray.AddMenuItem(l, "")
			it.Disable()
			if l == "" {
				it.Hide()
			}
			t.lines = append(t.lines, it)
		}
		t.login = systray.AddMenuItem(LoginTitle, "")
		t.login.Hide()
		go func() {
			for range t.login.ClickedCh {
				t.mu.Lock()
				u := t.url
				t.mu.Unlock()
				openURL(u)
			}
		}()
		if len(spec.Actions) > 0 {
			systray.AddSeparator()
		}
		for i, a := range spec.Actions {
			t.actionsVisible[i] = !a.Hidden
			it := systray.AddMenuItem(a.Title, "")
			if a.Hidden {
				it.Hide()
			}
			t.actions = append(t.actions, it)
			fn := a.Fn
			go func() {
				for range it.ClickedCh {
					fn()
				}
			}()
		}
		if ready != nil {
			ready(t)
		}
	}, exit)
}

// Quit ends Run.
func Quit() { systray.Quit() }

// appleScriptString quotes s as an AppleScript string literal.
func appleScriptString(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	return `"` + s + `"`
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

type headless struct {
	logf func(format string, args ...any)

	mu      sync.Mutex
	icon    Icon
	title   string
	lines   []string
	url     string
	actions []bool
}

// Headless returns a Handle that logs every change instead of drawing a
// menu.
func Headless(spec Spec, logf func(format string, args ...any)) Handle {
	h := &headless{logf: logf, title: spec.Title, lines: append([]string(nil), spec.Lines...)}
	for _, a := range spec.Actions {
		h.actions = append(h.actions, !a.Hidden)
	}
	return h
}

func (h *headless) SetIcon(icon Icon) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.icon = icon
}

func (h *headless) SetTitle(text string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if text != h.title {
		h.title = text
		h.logf("status: %s", text)
	}
}

func (h *headless) SetLine(i int, text string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if i >= 0 && i < len(h.lines) && h.lines[i] != text {
		h.lines[i] = text
		if text != "" {
			h.logf("status: %s", text)
		}
	}
}

func (h *headless) SetActionVisible(i int, visible bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if i >= 0 && i < len(h.actions) {
		h.actions[i] = visible
	}
}

func (h *headless) SetLogin(url string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if url != h.url {
		h.url = url
		if url != "" {
			h.logf("login URL: %s", url)
		}
	}
}
