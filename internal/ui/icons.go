package ui

import (
	"bytes"
	"encoding/binary"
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

	greenICOOnce sync.Once
	greenICOData []byte

	amberICOOnce sync.Once
	amberICOData []byte

	grayICOOnce sync.Once
	grayICOData []byte

	tGreenPNGOnce sync.Once
	tGreenPNGData []byte

	tYellowPNGOnce sync.Once
	tYellowPNGData []byte

	tGrayPNGOnce sync.Once
	tGrayPNGData []byte

	tGreenICOOnce sync.Once
	tGreenICOData []byte

	tYellowICOOnce sync.Once
	tYellowICOData []byte

	tGrayICOOnce sync.Once
	tGrayICOData []byte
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

func checkGreenIconICO() []byte {
	greenICOOnce.Do(func() {
		greenICOData = encodeICO(renderCheckImage(color.NRGBA{R: 40, G: 205, B: 65, A: 255}))
	})
	return greenICOData
}

func checkAmberIconICO() []byte {
	amberICOOnce.Do(func() {
		amberICOData = encodeICO(renderCheckImage(color.NRGBA{R: 255, G: 159, B: 10, A: 255}))
	})
	return amberICOData
}

func checkGrayIconICO() []byte {
	grayICOOnce.Do(func() {
		grayICOData = encodeICO(renderCheckImage(color.NRGBA{R: 142, G: 142, B: 147, A: 255}))
	})
	return grayICOData
}

var (
	tGreenColor  = color.NRGBA{R: 40, G: 205, B: 65, A: 255}
	tYellowColor = color.NRGBA{R: 255, G: 196, B: 0, A: 255}
	tYellowHalo  = color.NRGBA{R: 20, G: 20, B: 25, A: 85}
	tGrayColor   = color.NRGBA{R: 142, G: 142, B: 147, A: 255}
)

func tGreenIconPNG() []byte {
	tGreenPNGOnce.Do(func() {
		tGreenPNGData = encodePNG(renderTImage(tGreenColor, color.NRGBA{}))
	})
	return tGreenPNGData
}

func tYellowIconPNG() []byte {
	tYellowPNGOnce.Do(func() {
		tYellowPNGData = encodePNG(renderTImage(tYellowColor, tYellowHalo))
	})
	return tYellowPNGData
}

func tGrayIconPNG() []byte {
	tGrayPNGOnce.Do(func() {
		tGrayPNGData = encodePNG(renderTImage(tGrayColor, color.NRGBA{}))
	})
	return tGrayPNGData
}

func tGreenIconICO() []byte {
	tGreenICOOnce.Do(func() {
		tGreenICOData = encodeICO(renderTImage(tGreenColor, color.NRGBA{}))
	})
	return tGreenICOData
}

func tYellowIconICO() []byte {
	tYellowICOOnce.Do(func() {
		tYellowICOData = encodeICO(renderTImage(tYellowColor, tYellowHalo))
	})
	return tYellowICOData
}

func tGrayIconICO() []byte {
	tGrayICOOnce.Do(func() {
		tGrayICOData = encodeICO(renderTImage(tGrayColor, color.NRGBA{}))
	})
	return tGrayICOData
}

func encodePNG(img *image.NRGBA) []byte {
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		return []byte{0}
	}
	return buf.Bytes()
}

func renderCheckPNG(fg color.NRGBA) []byte {
	return encodePNG(renderCheckImage(fg))
}

func smoothCoverage(sd, aaWidth float64) float64 {
	cov := 0.5 - sd/aaWidth
	if cov <= 0 {
		return 0
	}
	if cov >= 1 {
		return 1
	}
	return cov * cov * (3 - 2*cov)
}

func sdRoundRect(px, py, x0, y0, x1, y1, r float64) float64 {
	cx := (x0 + x1) * 0.5
	cy := (y0 + y1) * 0.5
	hx := (x1-x0)*0.5 - r
	hy := (y1-y0)*0.5 - r
	dx := math.Abs(px-cx) - hx
	dy := math.Abs(py-cy) - hy
	return math.Hypot(math.Max(dx, 0), math.Max(dy, 0)) + math.Min(math.Max(dx, dy), 0) - r
}

func renderTImage(fg, halo color.NRGBA) *image.NRGBA {
	const aaWidth = 1.1
	img := image.NewNRGBA(image.Rect(0, 0, checkIconSize, checkIconSize))
	fgMaxA := float64(fg.A) / 255.0
	haloMaxA := float64(halo.A) / 255.0

	for y := 0; y < checkIconSize; y++ {
		py := float64(y) + 0.5
		for x := 0; x < checkIconSize; x++ {
			px := float64(x) + 0.5
			sdBar := sdRoundRect(px, py, 5.5, 5.0, 26.5, 10.0, 1.2)
			sdStem := sdRoundRect(px, py, 13.3, 7.5, 18.7, 27.0, 1.2)
			sd := math.Min(sdBar, sdStem)

			fgA := smoothCoverage(sd, aaWidth) * fgMaxA
			var haloA float64
			if halo.A > 0 {
				haloA = smoothCoverage(sd-0.85, aaWidth) * haloMaxA
			}
			outA := fgA + haloA*(1.0-fgA)
			if outA <= 0 {
				continue
			}
			a := uint8(math.Round(outA * 255.0))
			if a == 0 {
				continue
			}
			r := (float64(fg.R)*fgA + float64(halo.R)*haloA*(1.0-fgA)) / outA
			g := (float64(fg.G)*fgA + float64(halo.G)*haloA*(1.0-fgA)) / outA
			b := (float64(fg.B)*fgA + float64(halo.B)*haloA*(1.0-fgA)) / outA
			img.SetNRGBA(x, y, color.NRGBA{
				R: uint8(math.Round(r)),
				G: uint8(math.Round(g)),
				B: uint8(math.Round(b)),
				A: a,
			})
		}
	}
	return img
}

func renderCheckImage(fg color.NRGBA) *image.NRGBA {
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
	return img
}

// encodeICO packs img as a 1-entry 32-bit BGRA uncompressed DIB .ico image
// with a 1-bpp bottom-up AND mask so Windows Shell_NotifyIcon renders clean
// transparency without a C/PNG decoder dependency.
func encodeICO(img *image.NRGBA) []byte {
	b := img.Bounds()
	w, h := b.Dx(), b.Dy()
	andStride := ((w + 31) / 32) * 4
	xorSize := w * h * 4
	andSize := andStride * h
	dibHeaderSize := 40
	imageSize := xorSize + andSize
	bytesInRes := dibHeaderSize + imageSize

	var buf bytes.Buffer
	buf.Grow(6 + 16 + bytesInRes)

	// ICONDIR (6 bytes)
	_ = binary.Write(&buf, binary.LittleEndian, [3]uint16{0, 1, 1})

	// ICONDIRENTRY (16 bytes)
	var bw, bh uint8
	if w < 256 {
		bw = uint8(w)
	}
	if h < 256 {
		bh = uint8(h)
	}
	buf.WriteByte(bw)
	buf.WriteByte(bh)
	buf.WriteByte(0) // bColorCount
	buf.WriteByte(0) // bReserved
	_ = binary.Write(&buf, binary.LittleEndian, uint16(1))           // wPlanes
	_ = binary.Write(&buf, binary.LittleEndian, uint16(32))          // wBitCount
	_ = binary.Write(&buf, binary.LittleEndian, uint32(bytesInRes))  // dwBytesInRes
	_ = binary.Write(&buf, binary.LittleEndian, uint32(6+16))        // dwImageOffset

	// BITMAPINFOHEADER (40 bytes)
	_ = binary.Write(&buf, binary.LittleEndian, uint32(dibHeaderSize)) // biSize
	_ = binary.Write(&buf, binary.LittleEndian, int32(w))              // biWidth
	_ = binary.Write(&buf, binary.LittleEndian, int32(h*2))            // biHeight (XOR + AND)
	_ = binary.Write(&buf, binary.LittleEndian, uint16(1))             // biPlanes
	_ = binary.Write(&buf, binary.LittleEndian, uint16(32))            // biBitCount
	_ = binary.Write(&buf, binary.LittleEndian, uint32(0))             // biCompression (BI_RGB)
	_ = binary.Write(&buf, binary.LittleEndian, uint32(imageSize))     // biSizeImage
	_ = binary.Write(&buf, binary.LittleEndian, [4]uint32{})           // XPels, YPels, ClrUsed, ClrImportant

	// Bottom-up 32-bit BGRA XOR mask.
	for row := 0; row < h; row++ {
		y := b.Min.Y + h - 1 - row
		for col := 0; col < w; col++ {
			x := b.Min.X + col
			c := img.NRGBAAt(x, y)
			buf.WriteByte(c.B)
			buf.WriteByte(c.G)
			buf.WriteByte(c.R)
			buf.WriteByte(c.A)
		}
	}

	// Bottom-up 1-bpp AND mask (bit=1 marks fully transparent pixel).
	rowBuf := make([]byte, andStride)
	for row := 0; row < h; row++ {
		clear(rowBuf)
		y := b.Min.Y + h - 1 - row
		for col := 0; col < w; col++ {
			x := b.Min.X + col
			if img.NRGBAAt(x, y).A == 0 {
				rowBuf[col/8] |= 0x80 >> uint(col%8)
			}
		}
		buf.Write(rowBuf)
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
