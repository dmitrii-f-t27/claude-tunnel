package ui

import (
	"bytes"
	"encoding/binary"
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
		Footer: "Ternara lab · v0.14.0",
	}, func(string, ...any) {})

	var wg sync.WaitGroup
	icons := []Icon{IconNone, IconCheckTemplate, IconCheckGreen, IconTGray, IconTYellow, IconTGreen}
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 100; i++ {
				h.SetIcon(icons[(id+i)%len(icons)])
				h.SetTitle("t")
				h.SetTooltip("T — test")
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
	styleFooterItemSmall("Ternara lab · v0.14.0")
}

func TestEncodeICO(t *testing.T) {
	for _, tc := range []struct {
		name string
		data []byte
		r, g uint8
	}{
		{"green", checkGreenIconICO(), 40, 205},
		{"amber", checkAmberIconICO(), 255, 159},
		{"gray", checkGrayIconICO(), 142, 142},
	} {
		// 6 ICONDIR + 16 ICONDIRENTRY + 40 BITMAPINFOHEADER + 32*32*4 XOR + 32*4 AND
		const wantLen = 6 + 16 + 40 + 4096 + 128
		if len(tc.data) != wantLen {
			t.Fatalf("%s: len = %d, want %d", tc.name, len(tc.data), wantLen)
		}
		if idType := binary.LittleEndian.Uint16(tc.data[2:4]); idType != 1 {
			t.Fatalf("%s: ICONDIR type = %d, want 1", tc.name, idType)
		}
		if idCount := binary.LittleEndian.Uint16(tc.data[4:6]); idCount != 1 {
			t.Fatalf("%s: ICONDIR count = %d, want 1", tc.name, idCount)
		}
		if tc.data[6] != 32 || tc.data[7] != 32 {
			t.Fatalf("%s: entry dims = %dx%d, want 32x32", tc.name, tc.data[6], tc.data[7])
		}
		if bpp := binary.LittleEndian.Uint16(tc.data[12:14]); bpp != 32 {
			t.Fatalf("%s: entry bpp = %d, want 32", tc.name, bpp)
		}
		if res := binary.LittleEndian.Uint32(tc.data[14:18]); res != wantLen-22 {
			t.Fatalf("%s: dwBytesInRes = %d, want %d", tc.name, res, wantLen-22)
		}
		if off := binary.LittleEndian.Uint32(tc.data[18:22]); off != 22 {
			t.Fatalf("%s: dwImageOffset = %d, want 22", tc.name, off)
		}
		if biSize := binary.LittleEndian.Uint32(tc.data[22:26]); biSize != 40 {
			t.Fatalf("%s: biSize = %d, want 40", tc.name, biSize)
		}
		if biW := int32(binary.LittleEndian.Uint32(tc.data[26:30])); biW != 32 {
			t.Fatalf("%s: biWidth = %d, want 32", tc.name, biW)
		}
		if biH := int32(binary.LittleEndian.Uint32(tc.data[30:34])); biH != 64 {
			t.Fatalf("%s: biHeight = %d, want 64", tc.name, biH)
		}
		if biBPP := binary.LittleEndian.Uint16(tc.data[36:38]); biBPP != 32 {
			t.Fatalf("%s: biBitCount = %d, want 32", tc.name, biBPP)
		}
		// Check AND mask has both transparent (1) and opaque (0) pixels, and XOR has non-zero color pixels matching fg.
		andMask := tc.data[62+4096:]
		hasZeroBit, hasOneBit := false, false
		for _, b := range andMask {
			if b != 0 {
				hasOneBit = true
			}
			if b != 0xff {
				hasZeroBit = true
			}
		}
		if !hasZeroBit || !hasOneBit {
			t.Fatalf("%s: AND mask expected mixed opaque/transparent bits", tc.name)
		}
		xorPix := tc.data[62 : 62+4096]
		opaqueFG := 0
		for i := 0; i < len(xorPix); i += 4 {
			a := xorPix[i+3]
			if a == 255 {
				opaqueFG++
				if xorPix[i+2] != tc.r || xorPix[i+1] != tc.g {
					t.Fatalf("%s: opaque pixel RGB = (%d,%d), want (%d,%d)", tc.name, xorPix[i+2], xorPix[i+1], tc.r, tc.g)
				}
			}
		}
		if opaqueFG == 0 {
			t.Fatalf("%s: expected opaque checkmark pixels", tc.name)
		}
	}
}

func TestTIconsPNGAndICO(t *testing.T) {
	tCases := []struct {
		name  string
		png   []byte
		ico   []byte
		color color.NRGBA
		halo  bool
	}{
		{"green", tGreenIconPNG(), tGreenIconICO(), tGreenColor, false},
		{"yellow", tYellowIconPNG(), tYellowIconICO(), tYellowColor, true},
		{"gray", tGrayIconPNG(), tGrayIconICO(), tGrayColor, false},
	}
	for _, tc := range tCases {
		img, err := png.Decode(bytes.NewReader(tc.png))
		if err != nil {
			t.Fatalf("%s PNG decode: %v", tc.name, err)
		}
		b := img.Bounds()
		if b.Dx() != 32 || b.Dy() != 32 {
			t.Fatalf("%s PNG size %dx%d, want 32x32", tc.name, b.Dx(), b.Dy())
		}
		// Left wing (6,9), right wing (25,9), center column (16,19) must match exact solid tray T color.
		for _, pt := range [][2]int{{6, 9}, {25, 9}, {16, 19}} {
			c := color.NRGBAModel.Convert(img.At(pt[0], pt[1])).(color.NRGBA)
			if c != tc.color {
				t.Fatalf("%s mark pixel (%d,%d) = %+v, want %+v", tc.name, pt[0], pt[1], c, tc.color)
			}
		}
		// V-gap (16,7) and top-right corner (28,3) must stay transparent (no status dot on tray icon).
		for _, gap := range [][2]int{{16, 7}, {28, 3}, {0, 0}} {
			c := color.NRGBAModel.Convert(img.At(gap[0], gap[1])).(color.NRGBA)
			if c.A != 0 {
				t.Fatalf("%s transparent point (%d,%d) = %+v, want A=0", tc.name, gap[0], gap[1], c)
			}
		}
		haloPixels := 0
		for y := 0; y < 32; y++ {
			for x := 0; x < 32; x++ {
				c := color.NRGBAModel.Convert(img.At(x, y)).(color.NRGBA)
				if c.A > 0 && c.A <= 90 && c.R < 50 && c.G < 50 && c.B < 50 {
					haloPixels++
				}
			}
		}
		if tc.halo && haloPixels == 0 {
			t.Fatalf("%s PNG expected translucent dark halo pixels", tc.name)
		}
		if !tc.halo && haloPixels != 0 {
			t.Fatalf("%s PNG unexpected %d halo pixels", tc.name, haloPixels)
		}

		const wantICOLen = 6 + 16 + 40 + 4096 + 128
		if len(tc.ico) != wantICOLen {
			t.Fatalf("%s ICO len = %d, want %d", tc.name, len(tc.ico), wantICOLen)
		}
		if binary.LittleEndian.Uint16(tc.ico[2:4]) != 1 || binary.LittleEndian.Uint16(tc.ico[4:6]) != 1 {
			t.Fatalf("%s ICO bad ICONDIR header", tc.name)
		}
		if tc.ico[6] != 32 || tc.ico[7] != 32 || binary.LittleEndian.Uint16(tc.ico[36:38]) != 32 {
			t.Fatalf("%s ICO bad dimensions/bpp", tc.name)
		}
		andMask := tc.ico[62+4096:]
		hasZero, hasOne := false, false
		for _, v := range andMask {
			if v != 0 {
				hasOne = true
			}
			if v != 0xff {
				hasZero = true
			}
		}
		if !hasZero || !hasOne {
			t.Fatalf("%s ICO AND mask expected mixed opaque/transparent bits", tc.name)
		}
		xorPix := tc.ico[62 : 62+4096]
		opaqueMatch := 0
		for i := 0; i < len(xorPix); i += 4 {
			if xorPix[i+3] == 255 && xorPix[i+2] == tc.color.R && xorPix[i+1] == tc.color.G && xorPix[i] == tc.color.B {
				opaqueMatch++
			}
		}
		if opaqueMatch == 0 {
			t.Fatalf("%s ICO missing opaque T pixels matching %+v", tc.name, tc.color)
		}
	}
}
