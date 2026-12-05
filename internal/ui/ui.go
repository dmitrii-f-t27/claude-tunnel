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

// Toggle is one checkable menu item. Fn runs on its own goroutine.
type Toggle struct {
	Title   string
	Checked bool
	Fn      func()
}

// Spec describes a menu: a title, status lines (not clickable), a hidden
// login item, optional checkable toggles, then the actions.
type Spec struct {
	Title         string
	Lines         []string
	TogglesHeader string
	Toggles       []Toggle
	Actions       []Action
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
	// SetToggleChecked updates the checkmark state of toggle i.
	SetToggleChecked(i int, checked bool)
}

type tray struct {
	lines   []*systray.MenuItem
	toggles []*systray.MenuItem
	actions []*systray.MenuItem
	login   *systray.MenuItem

	mu             sync.Mutex
	icon           Icon
	title          string
	lineTexts      []string
	url            string
	togglesChecked []bool
	actionsVisible []bool
}

func (t *tray) SetIcon(icon Icon) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if icon == t.icon {
		return
	}
	t.icon = icon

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
	defer t.mu.Unlock()
	if text == t.title {
		return
	}
	t.title = text
	systray.SetTitle(text)
}

func (t *tray) SetLine(i int, text string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if i < 0 || i >= len(t.lines) || t.lineTexts[i] == text {
		return
	}
	t.lineTexts[i] = text
	it := t.lines[i]

	if text == "" {
		it.Hide()
		return
	}
	it.SetTitle(text)
	it.Show()
}

func (t *tray) SetActionVisible(i int, visible bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if i < 0 || i >= len(t.actions) || t.actionsVisible[i] == visible {
		return
	}
	t.actionsVisible[i] = visible
	it := t.actions[i]

	if visible {
		it.Show()
	} else {
		it.Hide()
	}
}

func (t *tray) SetToggleChecked(i int, checked bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if i < 0 || i >= len(t.toggles) || t.togglesChecked[i] == checked {
		return
	}
	t.togglesChecked[i] = checked
	it := t.toggles[i]
	if checked {
		it.Check()
	} else {
		it.Uncheck()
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
			togglesChecked: make([]bool, len(spec.Toggles)),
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
		if len(spec.Toggles) > 0 {
			systray.AddSeparator()
			if spec.TogglesHeader != "" {
				hdr := systray.AddMenuItem(spec.TogglesHeader, "")
				hdr.Disable()
			}
			for i, tg := range spec.Toggles {
				t.togglesChecked[i] = tg.Checked
				it := systray.AddMenuItemCheckbox(tg.Title, "", tg.Checked)
				t.toggles = append(t.toggles, it)
				fn := tg.Fn
				go func() {
					for range it.ClickedCh {
						if fn != nil {
							fn()
						}
					}
				}()
			}
		}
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
	toggles []bool
	actions []bool
}

// Headless returns a Handle that logs every change instead of drawing a
// menu.
func Headless(spec Spec, logf func(format string, args ...any)) Handle {
	h := &headless{logf: logf, title: spec.Title, lines: append([]string(nil), spec.Lines...)}
	for _, tg := range spec.Toggles {
		h.toggles = append(h.toggles, tg.Checked)
	}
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

func (h *headless) SetToggleChecked(i int, checked bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if i >= 0 && i < len(h.toggles) {
		h.toggles[i] = checked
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
