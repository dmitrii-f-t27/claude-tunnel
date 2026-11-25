package ui

import (
	"bytes"
	"image"
	"image/color"
	"image/png"
	"math"
	"sync"
)

const (
	checkIconSize   = 32
	checkStrokeRad  = 2.65
	checkAAWidth    = 1.2
)

var (
	templateIconOnce sync.Once
	templateIconData []byte

	greenIconOnce sync.Once
	greenIconData []byte
)

func checkTemplateIconPNG() []byte {
	templateIconOnce.Do(func() {
		templateIconData = renderCheckPNG(color.NRGBA{R: 0, G: 0, B: 0, A: 255})
	})
	return templateIconData
}

func checkGreenIconPNG() []byte {
	greenIconOnce.Do(func() {
		greenIconData = renderCheckPNG(color.NRGBA{R: 40, G: 205, B: 65, A: 255})
	})
	return greenIconData
}

func renderCheckPNG(fg color.NRGBA) []byte {
	img := image.NewNRGBA(image.Rect(0, 0, checkIconSize, checkIconSize))
	for y := 0; y < checkIconSize; y++ {
		py := float64(y) + 0.5
		for x := 0; x < checkIconSize; x++ {
			px := float64(x) + 0.5
			d1 := distSegment(px, py, 5.5, 16.5, 12.5, 23.5)
			d2 := distSegment(px, py, 12.5, 23.5, 26.5, 8.5)
			d := math.Min(d1, d2)
			sd := d - checkStrokeRad
			cov := 0.5 - sd/checkAAWidth
			if cov <= 0 {
				continue
			}
			if cov >= 1 {
				cov = 1
			} else {
				cov = cov * cov * (3 - 2*cov)
			}
			a := uint8(math.Round(cov * float64(fg.A)))
			if a == 0 {
				continue
			}
			img.SetNRGBA(x, y, color.NRGBA{R: fg.R, G: fg.G, B: fg.B, A: a})
		}
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		return []byte{0}
	}
	return buf.Bytes()
}

func distSegment(px, py, ax, ay, bx, by float64) float64 {
	vx, vy := bx-ax, by-ay
	wx, wy := px-ax, py-ay
	len2 := vx*vx + vy*vy
	t := 0.0
	if len2 > 0 {
		t = (wx*vx + wy*vy) / len2
		if t < 0 {
			t = 0
		} else if t > 1 {
			t = 1
		}
	}
	return math.Hypot(px-(ax+t*vx), py-(ay+t*vy))
}
