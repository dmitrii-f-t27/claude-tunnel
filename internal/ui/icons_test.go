package ui

import (
	"bytes"
	"image/color"
	"image/png"
	"sync"
	"testing"
)

func TestCheckIcons(t *testing.T) {
	for _, tc := range []struct {
		name  string
		bytes []byte
		green bool
	}{
		{name: "template", bytes: checkTemplateIconPNG(), green: false},
		{name: "green", bytes: checkGreenIconPNG(), green: true},
	} {
		img, err := png.Decode(bytes.NewReader(tc.bytes))
		if err != nil {
			t.Fatalf("%s: png.Decode: %v", tc.name, err)
		}
		b := img.Bounds()
		if b.Dx() != 32 || b.Dy() != 32 {
			t.Fatalf("%s: size %dx%d, want 32x32", tc.name, b.Dx(), b.Dy())
		}
		opaque := 0
		for y := b.Min.Y; y < b.Max.Y; y++ {
			for x := b.Min.X; x < b.Max.X; x++ {
				c := color.NRGBAModel.Convert(img.At(x, y)).(color.NRGBA)
				if c.A > 200 {
					opaque++
				}
				if tc.green {
					if c.A > 0 && !(c.G > c.R && c.G > c.B) {
						t.Fatalf("%s: pixel (%d,%d) = %+v, want green dominance", tc.name, x, y, c)
					}
				} else {
					if c.R != 0 || c.G != 0 || c.B != 0 {
						t.Fatalf("%s: pixel (%d,%d) = %+v, want black RGB", tc.name, x, y, c)
					}
				}
			}
		}
		if opaque == 0 {
			t.Fatalf("%s: no opaque pixels", tc.name)
		}
	}
}

func TestHeadlessSetIconConcurrent(t *testing.T) {
	h := Headless(Spec{
		Title: "CTS",
		Lines: []string{"l0", "l1"},
		SubMenus: SubMenuSpec{
			Slots:        2,
			LinesPerSlot: 2,
			Actions:      []SubMenuAction{{Title: "act"}},
		},
		SubMenusOverflow: true,
		TogglesHeader:    "Apps:",
		Toggles: []Toggle{
			{Title: "Chrome", Checked: false},
			{Title: "Claude", Checked: true},
		},
		Actions: []Action{
			{Title: "a0"},
		},
		Footer: "Ternara lab · v0.7.1",
	}, func(string, ...any) {})

	var wg sync.WaitGroup
	icons := []Icon{IconNone, IconCheckTemplate, IconCheckGreen}
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 100; i++ {
				h.SetIcon(icons[(id+i)%len(icons)])
				h.SetTitle("t")
				h.SetLine(0, "x")
				h.SetActionVisible(0, i%2 == 0)
				h.SetToggleChecked(i%2, (id+i)%2 == 0)
				h.SetSubMenu(i%2, SubMenuView{
					Title:   "peer",
					Lines:   []string{"l1", "l2"},
					Actions: []SubMenuActionView{{Title: "act", Disabled: i%2 == 0}},
				})
				h.SetSubMenuOverflow("more")
			}
		}(g)
	}
	wg.Wait()

	if got := appleScriptString("a\\b\"c\r\nd"); got != `"a\\b\"c d"` {
		t.Fatalf("appleScriptString = %s", got)
	}
	if v, ok := Prompt("t", "m", "d"); ok || v != "" {
		t.Fatalf("Prompt under go test = %q, %v", v, ok)
	}
}

func TestStyleFooterItemSmallSafe(t *testing.T) {
	styleFooterItemSmall("")
	styleFooterItemSmall("Ternara lab · v0.7.1")
}
