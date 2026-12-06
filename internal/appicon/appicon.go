// Package appicon renders the TernaraTunnel app icon ("Artefakt Night") using
// pure analytical SDF math and packs macOS .iconset PNGs and Windows x64 COFF
// .syso resource objects without cgo or external dependencies.
package appicon

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"math"
	"os"
	"path/filepath"
)

const (
	// TernaraViewBoxW and TernaraViewBoxH are the dimensions of the official
	// 3-part Ternara mark viewBox="121 301 1011 730".
	TernaraViewBoxW = 1011.0
	TernaraViewBoxH = 730.0
)

var (
	ternaraLeftWing = [][2]float64{
		{121, 301}, {437, 301}, {562, 426}, {470, 518}, {121, 518},
	}
	ternaraRightWing = [][2]float64{
		{816, 301}, {1132, 301}, {1132, 518}, {783, 518}, {691, 426},
	}
	ternaraCenterCol = [][2]float64{
		{626.5, 441}, {739, 553}, {739, 1031}, {514, 1031}, {514, 553},
	}
)

// SDConvexPoly returns the signed distance from (px, py) to a convex polygon
// verts (negative inside, positive outside), invariant to CW or CCW winding.
func SDConvexPoly(px, py float64, verts [][2]float64) float64 {
	n := len(verts)
	if n < 3 {
		return math.Inf(1)
	}
	minD2 := math.Inf(1)
	hasPos := false
	hasNeg := false
	for i := 0; i < n; i++ {
		a := verts[i]
		b := verts[(i+1)%n]
		ex, ey := b[0]-a[0], b[1]-a[1]
		wx, wy := px-a[0], py-a[1]
		elen2 := ex*ex + ey*ey
		t := 0.0
		if elen2 > 0 {
			t = (wx*ex + wy*ey) / elen2
			if t < 0 {
				t = 0
			} else if t > 1 {
				t = 1
			}
		}
		dx := wx - ex*t
		dy := wy - ey*t
		if d2 := dx*dx + dy*dy; d2 < minD2 {
			minD2 = d2
		}
		cross := ex*wy - ey*wx
		if cross > 0 {
			hasPos = true
		} else if cross < 0 {
			hasNeg = true
		}
	}
	dist := math.Sqrt(minD2)
	if hasPos && hasNeg {
		return dist
	}
	return -dist
}

// SDTernaraMark returns the signed distance from (px, py) to the official
// 3-part Ternara "T" mark positioned with top-left (x0, y0) and width width.
func SDTernaraMark(px, py, x0, y0, width float64) float64 {
	if width <= 0 {
		return math.Inf(1)
	}
	scale := width / TernaraViewBoxW
	vx := 121.0 + (px-x0)/scale
	vy := 301.0 + (py-y0)/scale
	sdLeft := SDConvexPoly(vx, vy, ternaraLeftWing)
	sdRight := SDConvexPoly(vx, vy, ternaraRightWing)
	sdCenter := SDConvexPoly(vx, vy, ternaraCenterCol)
	return math.Min(sdLeft, math.Min(sdRight, sdCenter)) * scale
}

// SmoothCoverage returns smoothstep anti-aliased edge coverage for signed distance sd.
func SmoothCoverage(sd, aaWidth float64) float64 {
	cov := 0.5 - sd/aaWidth
	if cov <= 0 {
		return 0
	}
	if cov >= 1 {
		return 1
	}
	return cov * cov * (3 - 2*cov)
}

// SDRoundRect returns the exact signed distance from (px, py) to the rounded
// rectangle [x0, x1] x [y0, y1] with corner radius r.
func SDRoundRect(px, py, x0, y0, x1, y1, r float64) float64 {
	cx := (x0 + x1) * 0.5
	cy := (y0 + y1) * 0.5
	hx := (x1-x0)*0.5 - r
	hy := (y1-y0)*0.5 - r
	dx := math.Abs(px-cx) - hx
	dy := math.Abs(py-cy) - hy
	return math.Hypot(math.Max(dx, 0), math.Max(dy, 0)) + math.Min(math.Max(dx, dy), 0) - r
}

// EncodeICODIB packs img as a 40-byte BITMAPINFOHEADER followed by bottom-up
// 32-bit BGRA XOR pixels and a 1-bpp bottom-up AND mask (for both .ico files
// and Windows RT_ICON DIB resources).
func EncodeICODIB(img *image.NRGBA) []byte {
	b := img.Bounds()
	w, h := b.Dx(), b.Dy()
	andStride := ((w + 31) / 32) * 4
	xorSize := w * h * 4
	andSize := andStride * h
	const dibHeaderSize = 40
	imageSize := xorSize + andSize

	var buf bytes.Buffer
	buf.Grow(dibHeaderSize + imageSize)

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

type rgbStop struct {
	pos     float64
	r, g, b float64
}

var holoMarkStops = [6]rgbStop{
	{0.00, 0xE8, 0xEF, 0xF8},
	{0.20, 0x70, 0xDB, 0xE8},
	{0.40, 0x7F, 0xAF, 0xF2},
	{0.60, 0xB7, 0xA7, 0xEB},
	{0.80, 0xE3, 0xD5, 0xBA},
	{1.00, 0x91, 0xDD, 0xD8},
}

func sampleHoloGradient(u float64) (float64, float64, float64) {
	if u <= holoMarkStops[0].pos {
		s := holoMarkStops[0]
		return s.r, s.g, s.b
	}
	for i := 1; i < len(holoMarkStops); i++ {
		if u <= holoMarkStops[i].pos {
			a := holoMarkStops[i-1]
			b := holoMarkStops[i]
			t := (u - a.pos) / (b.pos - a.pos)
			return a.r + (b.r-a.r)*t, a.g + (b.g-a.g)*t, a.b + (b.b-a.b)*t
		}
	}
	s := holoMarkStops[len(holoMarkStops)-1]
	return s.r, s.g, s.b
}

// RenderAppIconImage analytically renders the TernaraTunnel "Artefakt Night"
// app icon at size×size pixels. When fullBleed is false (macOS .iconset), it
// uses the Apple HIG 824/1024 squircle proportion with a soft bottom drop
// shadow; when fullBleed is true (Windows .ico/.rsrc), it fills 92% of the
// canvas so 16×16 and 32×32 Explorer icons stay bold and legible.
func RenderAppIconImage(size int, fullBleed bool) *image.NRGBA {
	if size <= 0 {
		return image.NewNRGBA(image.Rectangle{})
	}
	img := image.NewNRGBA(image.Rect(0, 0, size, size))
	s := float64(size)

	w := s * (824.0 / 1024.0)
	if fullBleed {
		w = s * 0.92
	}
	margin := (s - w) * 0.5
	x0, y0 := margin, margin
	x1, y1 := margin+w, margin+w
	r := w * 0.2237
	cx, cy := s*0.5, s*0.5

	const aa = 1.2
	borderW := math.Max(1.0, w*0.012)

	// Coordinate grid steps.
	var gridDiv float64
	if size >= 64 {
		gridDiv = 8.0
	} else if size >= 32 {
		gridDiv = 4.0
	}
	gridHalfW := math.Max(0.45, w*0.0014)

	// Corner reticle brackets (only at size >= 48).
	showBrackets := size >= 48
	inset := 0.115 * w
	arm := 0.072 * w
	thick := math.Max(1.0, w*0.0065)
	bx0, by0 := x0+inset, y0+inset
	bx1, by1 := x1-inset, y1-inset

	// Center 3-part Ternara mark bounds.
	markW := 0.62 * w
	markH := markW * (TernaraViewBoxH / TernaraViewBoxW)
	markX0 := cx - markW*0.5
	markY0 := cy - markH*0.5

	// Green telemetry dot.
	dotX := x0 + 0.82*w
	dotY := y0 + 0.18*w
	dotR := math.Max(1.2, 0.025*w)
	dotGlowR := 2.4 * dotR

	// Artefakt Night palette: obsidian #0D1015 -> #08090C, telemetry dot #4CD972.
	const (
		bg0R, bg0G, bg0B    = 13.0, 16.0, 21.0
		bg1R, bg1G, bg1B    = 8.0, 9.0, 12.0
		dotRCol, dotGCol, dotBCol = 76.0, 217.0, 114.0
	)

	shadowDY := s * 0.015
	shadowBlur := s * 0.026

	for y := 0; y < size; y++ {
		py := float64(y) + 0.5
		for x := 0; x < size; x++ {
			px := float64(x) + 0.5

			// Base layer: soft drop shadow on non-fullBleed (macOS HIG) icons.
			var baseR, baseG, baseB, baseA float64
			if !fullBleed {
				shSD := SDRoundRect(px, py-shadowDY, x0, y0, x1, y1, r)
				if shSD < shadowBlur {
					shCov := 0.5 - shSD/(2.0*shadowBlur)
					if shCov > 0 {
						if shCov > 1 {
							shCov = 1
						}
						shCov = shCov * shCov * (3 - 2*shCov)
						baseA = 0.32 * shCov
					}
				}
			}

			// Squircle surface.
			sdSq := SDRoundRect(px, py, x0, y0, x1, y1, r)
			sqA := SmoothCoverage(sdSq, aa)

			var outR, outG, outB, outA float64
			if sqA > 0 {
				t := (((px - x0) / w) + ((py - y0) / w)) * 0.5
				if t < 0 {
					t = 0
				} else if t > 1 {
					t = 1
				}
				sr := bg0R + (bg1R-bg0R)*t
				sg := bg0G + (bg1G-bg0G)*t
				sb := bg0B + (bg1B-bg0B)*t

				// Subtle coordinate grid rgba(255,255,255,0.065).
				if gridDiv > 0 {
					gridSD := math.Inf(1)
					nLines := int(gridDiv)
					for i := 1; i < nLines; i++ {
						frac := float64(i) / gridDiv
						gx := x0 + w*frac
						gy := y0 + w*frac
						dLine := math.Min(math.Abs(px-gx)-gridHalfW, math.Abs(py-gy)-gridHalfW)
						if dLine < gridSD {
							gridSD = dLine
						}
					}
					if gCov := SmoothCoverage(gridSD, aa) * 0.065; gCov > 0 {
						sr += (255.0 - sr) * gCov
						sg += (255.0 - sg) * gCov
						sb += (255.0 - sb) * gCov
					}
				}

				// Corner reticle brackets rgba(255,255,255,0.34).
				if showBrackets {
					sdBrk := math.Min(
						math.Min(
							math.Min(SDRoundRect(px, py, bx0, by0, bx0+arm, by0+thick, 0), SDRoundRect(px, py, bx0, by0, bx0+thick, by0+arm, 0)),
							math.Min(SDRoundRect(px, py, bx1-arm, by0, bx1, by0+thick, 0), SDRoundRect(px, py, bx1-thick, by0, bx1, by0+arm, 0)),
						),
						math.Min(
							math.Min(SDRoundRect(px, py, bx0, by1-thick, bx0+arm, by1, 0), SDRoundRect(px, py, bx0, by1-arm, bx0+thick, by1, 0)),
							math.Min(SDRoundRect(px, py, bx1-arm, by1-thick, bx1, by1, 0), SDRoundRect(px, py, bx1-thick, by1-arm, bx1, by1, 0)),
						),
					)
					if bCov := SmoothCoverage(sdBrk, aa) * 0.34; bCov > 0 {
						sr += (255.0 - sr) * bCov
						sg += (255.0 - sg) * bCov
						sb += (255.0 - sb) * bCov
					}
				}

				// Holographic 3-part Ternara mark.
				sdMark := SDTernaraMark(px, py, markX0, markY0, markW)
				if mCov := SmoothCoverage(sdMark, aa); mCov > 0 {
					u := 0.65*((px-markX0)/markW) + 0.35*((py-markY0)/markH)
					if u < 0 {
						u = 0
					} else if u > 1 {
						u = 1
					}
					mr, mg, mb := sampleHoloGradient(u)
					sr += (mr - sr) * mCov
					sg += (mg - sg) * mCov
					sb += (mb - sb) * mCov
				}

				// Green telemetry dot + local radial glow.
				dotDist := math.Hypot(px-dotX, py-dotY)
				if dotDist < dotGlowR {
					norm := 1.0 - dotDist/dotGlowR
					glowCov := 0.22 * norm * norm
					sr += (dotRCol - sr) * glowCov
					sg += (dotGCol - sg) * glowCov
					sb += (dotBCol - sb) * glowCov
				}
				if dCov := SmoothCoverage(dotDist-dotR, aa); dCov > 0 {
					sr += (dotRCol - sr) * dCov
					sg += (dotGCol - sg) * dCov
					sb += (dotBCol - sb) * dCov
				}

				// Thin platinum squircle border rgba(255,255,255,0.22).
				if rim := 0.22 * (1.0 - SmoothCoverage(sdSq+borderW, aa)); rim > 0 {
					sr += (255.0 - sr) * rim
					sg += (255.0 - sg) * rim
					sb += (255.0 - sb) * rim
				}

				// Composite squircle over base drop shadow (source-over).
				outA = sqA + baseA*(1.0-sqA)
				outR = (sr*sqA + baseR*baseA*(1.0-sqA)) / outA
				outG = (sg*sqA + baseG*baseA*(1.0-sqA)) / outA
				outB = (sb*sqA + baseB*baseA*(1.0-sqA)) / outA
			} else {
				outA = baseA
				outR, outG, outB = baseR, baseG, baseB
			}

			if outA <= 0 {
				continue
			}
			a := uint8(math.Round(outA * 255.0))
			if a == 0 {
				continue
			}
			img.SetNRGBA(x, y, color.NRGBA{
				R: uint8(math.Round(outR)),
				G: uint8(math.Round(outG)),
				B: uint8(math.Round(outB)),
				A: a,
			})
		}
	}
	return img
}

type iconsetEntry struct {
	dim    int
	retina bool
	size   int
}

func (e iconsetEntry) filename() string {
	if e.retina {
		return fmt.Sprintf("icon_%dx%d%sx.png", e.dim, e.dim, "@2")
	}
	return fmt.Sprintf("icon_%dx%d.png", e.dim, e.dim)
}

var appIconSetEntries = []iconsetEntry{
	{16, false, 16},
	{16, true, 32},
	{32, false, 32},
	{32, true, 64},
	{128, false, 128},
	{128, true, 256},
	{256, false, 256},
	{256, true, 512},
	{512, false, 512},
	{512, true, 1024},
}

// WriteAppIconSet renders all 10 macOS HIG iconset PNGs into dir for iconutil.
func WriteAppIconSet(dir string) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("create iconset dir %s: %w", dir, err)
	}
	rendered := map[int][]byte{}
	for _, e := range appIconSetEntries {
		name := e.filename()
		data, ok := rendered[e.size]
		if !ok {
			var buf bytes.Buffer
			if err := png.Encode(&buf, RenderAppIconImage(e.size, false)); err != nil {
				return fmt.Errorf("encode %s: %w", name, err)
			}
			data = buf.Bytes()
			rendered[e.size] = data
		}
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o644); err != nil {
			return fmt.Errorf("write %s: %w", name, err)
		}
	}
	return nil
}

// BuildWindowsIconSYSO returns a 64-bit Windows COFF object (.syso) containing
// a .rsrc section with RT_GROUP_ICON (ID 1) and four RT_ICON entries (256 PNG,
// 48 DIB, 32 DIB, 16 DIB) plus COFF relocations and symbol table so Go's PE
// linker embeds the Explorer/taskbar icon into the Windows executable.
func BuildWindowsIconSYSO() ([]byte, error) {
	type iconSpec struct {
		id   uint16
		size int
		png  bool
	}
	specs := []iconSpec{
		{id: 1, size: 256, png: true},
		{id: 2, size: 48, png: false},
		{id: 3, size: 32, png: false},
		{id: 4, size: 16, png: false},
	}

	payloads := make([][]byte, 0, 5)
	var grp bytes.Buffer
	_ = binary.Write(&grp, binary.LittleEndian, [3]uint16{0, 1, uint16(len(specs))})

	for _, sp := range specs {
		img := RenderAppIconImage(sp.size, true)
		var data []byte
		if sp.png {
			var pbuf bytes.Buffer
			if err := png.Encode(&pbuf, img); err != nil {
				return nil, fmt.Errorf("encode %dx%d PNG icon: %w", sp.size, sp.size, err)
			}
			data = pbuf.Bytes()
		} else {
			data = EncodeICODIB(img)
		}
		payloads = append(payloads, data)

		var bw, bh uint8
		if sp.size < 256 {
			bw = uint8(sp.size)
			bh = uint8(sp.size)
		}
		// GRPICONDIRENTRY is 14 packed bytes.
		var entry [14]byte
		entry[0] = bw
		entry[1] = bh
		binary.LittleEndian.PutUint16(entry[4:6], 1)                  // wPlanes
		binary.LittleEndian.PutUint16(entry[6:8], 32)                 // wBitCount
		binary.LittleEndian.PutUint32(entry[8:12], uint32(len(data))) // dwBytesInRes
		binary.LittleEndian.PutUint16(entry[12:14], sp.id)            // nID
		grp.Write(entry[:])
	}
	payloads = append(payloads, grp.Bytes())

	// Build .rsrc section layout.
	const (
		offTypeDir       = 0
		offIconIDDir     = 32
		offGroupIDDir    = 80
		offLangDirsStart = 104
		offDataEntStart  = 224
		offPayloadsStart = 304

		rtIcon       uint32 = 3
		rtGroupIcon  uint32 = 14
		langENUS     uint32 = 0x0409
		dirBit       uint32 = 0x80000000
		numResources        = 5
	)

	var rsrc bytes.Buffer
	writeResDir := func(numID uint16) {
		var hdr [16]byte
		binary.LittleEndian.PutUint16(hdr[14:16], numID)
		rsrc.Write(hdr[:])
	}
	writeResEntry := func(id, offset uint32) {
		var ent [8]byte
		binary.LittleEndian.PutUint32(ent[0:4], id)
		binary.LittleEndian.PutUint32(ent[4:8], offset)
		rsrc.Write(ent[:])
	}

	// Level 1: RT_ICON (3) < RT_GROUP_ICON (14).
	writeResDir(2)
	writeResEntry(rtIcon, dirBit|offIconIDDir)
	writeResEntry(rtGroupIcon, dirBit|offGroupIDDir)

	// Level 2: RT_ICON IDs 1..4.
	writeResDir(4)
	for i := 0; i < 4; i++ {
		writeResEntry(uint32(i+1), dirBit|uint32(offLangDirsStart+i*24))
	}

	// Level 2: RT_GROUP_ICON ID 1.
	writeResDir(1)
	writeResEntry(1, dirBit|uint32(offLangDirsStart+4*24))

	// Level 3: 5 language directories -> 5 DATA_ENTRY offsets.
	for i := 0; i < numResources; i++ {
		writeResDir(1)
		writeResEntry(langENUS, uint32(offDataEntStart+i*16))
	}

	if rsrc.Len() != offDataEntStart {
		return nil, fmt.Errorf("unexpected .rsrc dir size %d", rsrc.Len())
	}

	// Compute 4-byte aligned payload offsets inside .rsrc.
	curOff := uint32(offPayloadsStart)
	payloadOffsets := make([]uint32, numResources)
	for i, p := range payloads {
		payloadOffsets[i] = curOff
		aligned := uint32((len(p) + 3) &^ 3)
		curOff += aligned
	}

	// 5 × IMAGE_RESOURCE_DATA_ENTRY (16 bytes each).
	relocOffsets := make([]uint32, numResources)
	for i, p := range payloads {
		relocOffsets[i] = uint32(rsrc.Len())
		var de [16]byte
		binary.LittleEndian.PutUint32(de[0:4], payloadOffsets[i])
		binary.LittleEndian.PutUint32(de[4:8], uint32(len(p)))
		rsrc.Write(de[:])
	}

	if rsrc.Len() != offPayloadsStart {
		return nil, fmt.Errorf("unexpected .rsrc entry end %d", rsrc.Len())
	}

	// Payloads padded to 4-byte alignment.
	for _, p := range payloads {
		rsrc.Write(p)
		for rsrc.Len()%4 != 0 {
			rsrc.WriteByte(0)
		}
	}

	rsrcBytes := rsrc.Bytes()

	// COFF file header (20) + 1 section header (40) = 60 bytes.
	const (
		coffMachineAMD64      uint16 = 0x8664
		coffSecHeaderEnd      uint32 = 60
		coffRelocSize         uint32 = 10
		coffImageRelAMD64Addr uint16 = 3 // IMAGE_REL_AMD64_ADDR32NB
		coffSymClassStatic    uint8  = 3 // IMAGE_SYM_CLASS_STATIC
		secCharsRsrc          uint32 = 0x40000040
	)

	relocTableOffset := coffSecHeaderEnd + uint32(len(rsrcBytes))
	symTableOffset := relocTableOffset + uint32(numResources)*coffRelocSize

	var coff bytes.Buffer
	coff.Grow(int(symTableOffset) + 18 + 4)

	// IMAGE_FILE_HEADER (20 bytes).
	var fileHdr [20]byte
	binary.LittleEndian.PutUint16(fileHdr[0:2], coffMachineAMD64)
	binary.LittleEndian.PutUint16(fileHdr[2:4], 1) // NumberOfSections
	binary.LittleEndian.PutUint32(fileHdr[8:12], symTableOffset)
	binary.LittleEndian.PutUint32(fileHdr[12:16], 1) // NumberOfSymbols
	coff.Write(fileHdr[:])

	// IMAGE_SECTION_HEADER ".rsrc" (40 bytes).
	var secHdr [40]byte
	copy(secHdr[0:8], ".rsrc")
	binary.LittleEndian.PutUint32(secHdr[16:20], uint32(len(rsrcBytes)))
	binary.LittleEndian.PutUint32(secHdr[20:24], coffSecHeaderEnd)
	binary.LittleEndian.PutUint32(secHdr[24:28], relocTableOffset)
	binary.LittleEndian.PutUint16(secHdr[32:34], uint16(numResources))
	binary.LittleEndian.PutUint32(secHdr[36:40], secCharsRsrc)
	coff.Write(secHdr[:])

	// Raw .rsrc section data.
	coff.Write(rsrcBytes)

	// 5 COFF relocations (packed 10 bytes each, no padding).
	for _, va := range relocOffsets {
		var rel [10]byte
		binary.LittleEndian.PutUint32(rel[0:4], va)
		binary.LittleEndian.PutUint32(rel[4:8], 0) // SymbolTableIndex (.rsrc)
		binary.LittleEndian.PutUint16(rel[8:10], coffImageRelAMD64Addr)
		coff.Write(rel[:])
	}

	// 1 COFF symbol (packed 18 bytes, no padding): ".rsrc" static section 1.
	var sym [18]byte
	copy(sym[0:8], ".rsrc")
	binary.LittleEndian.PutUint16(sym[12:14], 1) // SectionNumber = 1 (1-based)
	sym[16] = coffSymClassStatic
	coff.Write(sym[:])

	// Empty COFF string table (4-byte length = 4).
	_ = binary.Write(&coff, binary.LittleEndian, uint32(4))

	return coff.Bytes(), nil
}
