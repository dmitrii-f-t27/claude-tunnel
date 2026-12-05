// Package ui is the menu-bar interface. It is the only package that
// imports systray. Headless gives the same Handle without a menu: changes
// go to the log.
package ui

import (
	"runtime"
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

// SubMenuAction is one clickable action inside every pre-allocated submenu.
type SubMenuAction struct {
	Title string
	Fn    func(slot int)
}

// SubMenuSpec pre-allocates Slots top-level items, each with LinesPerSlot
// disabled detail lines followed by a separator and Actions.
type SubMenuSpec struct {
	Slots        int
	LinesPerSlot int
	Actions      []SubMenuAction
}

// SubMenuActionView sets the runtime title and disabled state of one action.
type SubMenuActionView struct {
	Title    string
	Disabled bool
}

// SubMenuView describes one pre-allocated submenu slot. Empty Title hides it.
type SubMenuView struct {
	Title   string
	Lines   []string
	Actions []SubMenuActionView
}

// Spec describes a menu: a title, status lines (not clickable), a hidden
// login item, optional pre-allocated submenus + overflow line, optional
// checkable toggles, the actions, and an optional disabled small-font footer.
type Spec struct {
	Icon             Icon
	Title            string
	Tooltip          string
	Lines            []string
	SubMenus         SubMenuSpec
	SubMenusOverflow bool
	TogglesHeader    string
	Toggles          []Toggle
	Actions          []Action
	Footer           string
}

// Icon is the menu-bar / tray icon.
type Icon int

const (
	IconNone Icon = iota
	IconCheckTemplate
	IconCheckGreen
	IconTGray
	IconTYellow
	IconTGreen
)

// Handle updates a running menu. It is safe for concurrent use.
type Handle interface {
	SetIcon(icon Icon)
	SetTitle(text string)
	SetTooltip(text string)
	// SetLine sets status line i; "" hides it.
	SetLine(i int, text string)
	// SetLogin shows the login item for url; "" hides it.
	SetLogin(url string)
	// SetActionVisible shows or hides action i.
	SetActionVisible(i int, visible bool)
	// SetToggleChecked updates the checkmark state of toggle i.
	SetToggleChecked(i int, checked bool)
	// SetSubMenu updates pre-allocated submenu slot. Empty Title hides it.
	SetSubMenu(slot int, view SubMenuView)
	// SetSubMenuOverflow updates the overflow status line; "" hides it.
	SetSubMenuOverflow(text string)
}

type subMenuSlot struct {
	parent       *systray.MenuItem
	lines        []*systray.MenuItem
	actions      []*systray.MenuItem
	visible      bool
	title        string
	lineTexts    []string
	actionStates []SubMenuActionView
}

type tray struct {
	lines    []*systray.MenuItem
	subMenus []subMenuSlot
	overflow *systray.MenuItem
	toggles  []*systray.MenuItem
	actions  []*systray.MenuItem
	login    *systray.MenuItem

	mu             sync.Mutex
	icon           Icon
	title          string
	tooltip        string
	lineTexts      []string
	url            string
	overflowText   string
	togglesChecked []bool
	actionsVisible []bool
}

func applyTrayIcon(icon Icon) {
	if runtime.GOOS == "windows" {
		switch icon {
		case IconTGray:
			systray.SetIcon(tGrayIconICO())
		case IconTYellow:
			systray.SetIcon(tYellowIconICO())
		case IconTGreen:
			systray.SetIcon(tGreenIconICO())
		case IconCheckGreen:
			systray.SetIcon(checkGreenIconICO())
		case IconCheckTemplate:
			systray.SetIcon(checkAmberIconICO())
		default:
			systray.SetIcon(tGrayIconICO())
		}
		return
	}

	switch icon {
	case IconCheckTemplate:
		b := checkTemplateIconPNG()
		systray.SetTemplateIcon(b, b)
	case IconCheckGreen:
		systray.SetIcon(checkGreenIconPNG())
	case IconTGray:
		systray.SetIcon(tGrayIconPNG())
	case IconTYellow:
		systray.SetIcon(tYellowIconPNG())
	case IconTGreen:
		systray.SetIcon(tGreenIconPNG())
	default:
		// systray_darwin.go indexes &iconBytes[0]; a single non-image byte
		// avoids a nil/empty slice panic and clears statusItem.button.image.
		systray.SetIcon([]byte{0})
	}
}

func (t *tray) SetIcon(icon Icon) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if icon == t.icon {
		return
	}
	t.icon = icon
	applyTrayIcon(icon)
}

func (t *tray) SetTitle(text string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if text == t.title {
		return
	}
	t.title = text
	if runtime.GOOS == "windows" {
		return
	}
	systray.SetTitle(text)
}

func (t *tray) SetTooltip(text string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if text == t.tooltip {
		return
	}
	t.tooltip = text
	systray.SetTooltip(text)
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

func (t *tray) SetSubMenu(slot int, view SubMenuView) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if slot < 0 || slot >= len(t.subMenus) {
		return
	}
	s := &t.subMenus[slot]
	if view.Title == "" {
		if s.visible {
			s.visible = false
			s.parent.Hide()
		}
		return
	}
	if s.title != view.Title {
		s.title = view.Title
		s.parent.SetTitle(view.Title)
	}
	if !s.visible {
		s.visible = true
		s.parent.Show()
	}
	for i, it := range s.lines {
		text := ""
		if i < len(view.Lines) {
			text = view.Lines[i]
		}
		if s.lineTexts[i] == text {
			continue
		}
		s.lineTexts[i] = text
		if text == "" {
			it.Hide()
		} else {
			it.SetTitle(text)
			it.Show()
		}
	}
	for i, it := range s.actions {
		if i >= len(view.Actions) {
			continue
		}
		av := view.Actions[i]
		if av.Title != "" && s.actionStates[i].Title != av.Title {
			s.actionStates[i].Title = av.Title
			it.SetTitle(av.Title)
		}
		if s.actionStates[i].Disabled != av.Disabled {
			s.actionStates[i].Disabled = av.Disabled
			if av.Disabled {
				it.Disable()
			} else {
				it.Enable()
			}
		}
	}
}

func (t *tray) SetSubMenuOverflow(text string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.overflow == nil || t.overflowText == text {
		return
	}
	t.overflowText = text
	if text == "" {
		t.overflow.Hide()
	} else {
		t.overflow.SetTitle(text)
		t.overflow.Show()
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

// Run shows the menu and blocks until Quit. It must run on the main
// goroutine. ready gets the Handle once the menu exists; exit runs when
// the menu loop ends.
func Run(spec Spec, ready func(Handle), exit func()) {
	systray.Run(func() {
		initTooltip := spec.Tooltip
		if initTooltip == "" {
			initTooltip = "Claude Tunnel"
		}
		initIcon := spec.Icon
		if runtime.GOOS == "windows" {
			if initIcon == IconNone {
				initIcon = IconTYellow
			}
			applyTrayIcon(initIcon)
			systray.SetTooltip(initTooltip)
		} else {
			systray.SetTitle(spec.Title)
			if initIcon != IconNone {
				applyTrayIcon(initIcon)
			}
			systray.SetTooltip(initTooltip)
		}
		t := &tray{
			icon:           initIcon,
			title:          spec.Title,
			tooltip:        initTooltip,
			lineTexts:      append([]string(nil), spec.Lines...),
			subMenus:       make([]subMenuSlot, spec.SubMenus.Slots),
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
		if spec.SubMenus.Slots > 0 {
			for slot := 0; slot < spec.SubMenus.Slots; slot++ {
				slotIdx := slot
				p := systray.AddMenuItem("", "")
				p.Hide()
				s := subMenuSlot{
					parent:       p,
					lines:        make([]*systray.MenuItem, spec.SubMenus.LinesPerSlot),
					lineTexts:    make([]string, spec.SubMenus.LinesPerSlot),
					actions:      make([]*systray.MenuItem, len(spec.SubMenus.Actions)),
					actionStates: make([]SubMenuActionView, len(spec.SubMenus.Actions)),
				}
				// Child items must be added before AddSeparator so parentItem.submenu exists.
				for i := 0; i < spec.SubMenus.LinesPerSlot; i++ {
					ch := p.AddSubMenuItem("", "")
					ch.Disable()
					ch.Hide()
					s.lines[i] = ch
				}
				if len(spec.SubMenus.Actions) > 0 && spec.SubMenus.LinesPerSlot > 0 {
					p.AddSeparator()
				}
				for i, a := range spec.SubMenus.Actions {
					actItem := p.AddSubMenuItem(a.Title, "")
					s.actions[i] = actItem
					s.actionStates[i] = SubMenuActionView{Title: a.Title}
					fn := a.Fn
					go func() {
						for range actItem.ClickedCh {
							if fn != nil {
								fn(slotIdx)
							}
						}
					}()
				}
				t.subMenus[slot] = s
			}
		}
		if spec.SubMenusOverflow {
			ov := systray.AddMenuItem("", "")
			ov.Disable()
			ov.Hide()
			t.overflow = ov
		}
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
		if spec.Footer != "" {
			systray.AddSeparator()
			ft := systray.AddMenuItem(spec.Footer, "")
			ft.Disable()
			styleFooterItemSmall(spec.Footer)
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
	s = strings.ReplaceAll(s, "\r", "")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	return `"` + s + `"`
}

type headless struct {
	logf func(format string, args ...any)

	mu       sync.Mutex
	icon     Icon
	title    string
	tooltip  string
	lines    []string
	url      string
	subMenus []SubMenuView
	overflow string
	toggles  []bool
	actions  []bool
}

// Headless returns a Handle that logs every change instead of drawing a
// menu.
func Headless(spec Spec, logf func(format string, args ...any)) Handle {
	h := &headless{
		logf:     logf,
		icon:     spec.Icon,
		title:    spec.Title,
		tooltip:  spec.Tooltip,
		lines:    append([]string(nil), spec.Lines...),
		subMenus: make([]SubMenuView, spec.SubMenus.Slots),
	}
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

func (h *headless) SetTooltip(text string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if text != h.tooltip {
		h.tooltip = text
		if h.title == "" && text != "" {
			h.logf("status: %s", text)
		}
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

func (h *headless) SetSubMenu(slot int, view SubMenuView) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if slot < 0 || slot >= len(h.subMenus) {
		return
	}
	cp := SubMenuView{
		Title:   view.Title,
		Lines:   append([]string(nil), view.Lines...),
		Actions: append([]SubMenuActionView(nil), view.Actions...),
	}
	h.subMenus[slot] = cp
}

func (h *headless) SetSubMenuOverflow(text string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.overflow = text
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
