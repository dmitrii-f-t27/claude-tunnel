package ui

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"image/color"
	"image/png"
	"os"
	"path/filepath"
	"testing"
)

func TestRenderAppIconImage(t *testing.T) {
	for _, fullBleed := range []bool{false, true} {
		for _, size := range []int{16, 32, 48, 256} {
			img := RenderAppIconImage(size, fullBleed)
			b := img.Bounds()
			if b.Dx() != size || b.Dy() != size {
				t.Fatalf("size=%d fullBleed=%v: got %dx%d", size, fullBleed, b.Dx(), b.Dy())
			}
			// Corner (0,0) outside squircle must be transparent.
			if c := img.NRGBAAt(0, 0); c.A != 0 {
				t.Fatalf("size=%d fullBleed=%v: corner (0,0) = %+v, want A=0", size, fullBleed, c)
			}
			// Center pixel belongs to the green letter T stem (#28CD41).
			mid := img.NRGBAAt(size/2, size/2)
			wantGreen := color.NRGBA{R: 40, G: 205, B: 65, A: 255}
			if mid != wantGreen {
				t.Fatalf("size=%d fullBleed=%v: center pixel = %+v, want %+v", size, fullBleed, mid, wantGreen)
			}
			// Dark squircle background pixel (offset horizontally away from stem, inside squircle).
			bgPtX := size/4 + 1
			bgPtY := size * 3 / 4
			bg := img.NRGBAAt(bgPtX, bgPtY)
			if bg.A != 255 || bg.R >= 50 || bg.G >= 100 || bg.B >= 80 {
				t.Fatalf("size=%d fullBleed=%v: bg pixel (%d,%d) = %+v, want opaque dark navy/emerald", size, fullBleed, bgPtX, bgPtY, bg)
			}
		}
	}
}

func TestWriteAppIconSet(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "AppIcon.iconset")
	if err := WriteAppIconSet(dir); err != nil {
		t.Fatalf("WriteAppIconSet: %v", err)
	}
	wantSizes := map[string]int{}
	for _, dim := range []int{16, 32, 128, 256, 512} {
		wantSizes[fmt.Sprintf("icon_%dx%d.png", dim, dim)] = dim
		wantSizes[fmt.Sprintf("icon_%dx%d%sx.png", dim, dim, "@2")] = dim * 2
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != len(wantSizes) {
		t.Fatalf("iconset count = %d, want %d", len(entries), len(wantSizes))
	}
	for name, wantDim := range wantSizes {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		cfg, err := png.DecodeConfig(bytes.NewReader(data))
		if err != nil {
			t.Fatalf("decode %s: %v", name, err)
		}
		if cfg.Width != wantDim || cfg.Height != wantDim {
			t.Fatalf("%s dims = %dx%d, want %dx%d", name, cfg.Width, cfg.Height, wantDim, wantDim)
		}
	}
}

func TestBuildWindowsIconSYSO(t *testing.T) {
	data, err := BuildWindowsIconSYSO()
	if err != nil {
		t.Fatalf("BuildWindowsIconSYSO: %v", err)
	}
	if len(data) < 60 {
		t.Fatalf("syso too short: %d", len(data))
	}

	// COFF header checks.
	if machine := binary.LittleEndian.Uint16(data[0:2]); machine != 0x8664 {
		t.Fatalf("Machine = 0x%x, want 0x8664", machine)
	}
	if numSec := binary.LittleEndian.Uint16(data[2:4]); numSec != 1 {
		t.Fatalf("NumberOfSections = %d, want 1", numSec)
	}
	symOff := binary.LittleEndian.Uint32(data[8:12])
	numSym := binary.LittleEndian.Uint32(data[12:16])
	if numSym != 1 {
		t.Fatalf("NumberOfSymbols = %d, want 1", numSym)
	}

	// Section header ".rsrc" at offset 20.
	sec := data[20:60]
	if string(sec[0:8]) != ".rsrc\x00\x00\x00" {
		t.Fatalf("Section name = %q", string(sec[0:8]))
	}
	rawSize := binary.LittleEndian.Uint32(sec[16:20])
	rawPtr := binary.LittleEndian.Uint32(sec[20:24])
	relocPtr := binary.LittleEndian.Uint32(sec[24:28])
	numReloc := binary.LittleEndian.Uint16(sec[32:34])
	chars := binary.LittleEndian.Uint32(sec[36:40])
	if rawPtr != 60 || rawSize == 0 || rawSize%4 != 0 {
		t.Fatalf("rawPtr=%d rawSize=%d", rawPtr, rawSize)
	}
	if relocPtr != rawPtr+rawSize || numReloc != 5 || chars != 0x40000040 {
		t.Fatalf("relocPtr=%d numReloc=%d chars=0x%x", relocPtr, numReloc, chars)
	}
	if symOff != relocPtr+5*10 {
		t.Fatalf("symOff=%d, want %d", symOff, relocPtr+50)
	}
	if uint32(len(data)) != symOff+18+4 {
		t.Fatalf("total len=%d, want %d", len(data), symOff+22)
	}

	// Verify 5 COFF relocations pointing to the 5 DATA_ENTRY OffsetToData fields.
	rsrc := data[rawPtr : rawPtr+rawSize]
	for i := 0; i < 5; i++ {
		rel := data[relocPtr+uint32(i)*10 : relocPtr+uint32(i+1)*10]
		va := binary.LittleEndian.Uint32(rel[0:4])
		symIdx := binary.LittleEndian.Uint32(rel[4:8])
		typ := binary.LittleEndian.Uint16(rel[8:10])
		if va != uint32(224+i*16) || symIdx != 0 || typ != 3 {
			t.Fatalf("reloc %d = (va=%d sym=%d type=%d)", i, va, symIdx, typ)
		}
	}

	// Symbol table entry: static .rsrc in section 1, plus empty string table length 4.
	sym := data[symOff : symOff+18]
	if string(sym[0:8]) != ".rsrc\x00\x00\x00" || binary.LittleEndian.Uint16(sym[12:14]) != 1 || sym[16] != 3 {
		t.Fatalf("unexpected COFF symbol: %x", sym)
	}
	if strLen := binary.LittleEndian.Uint32(data[symOff+18 : symOff+22]); strLen != 4 {
		t.Fatalf("string table len = %d, want 4", strLen)
	}

	// Check resource payloads: 1=256x256 PNG, 2..4=DIB (biSize=40), 5=GRPICONDIR (0,1,4).
	readEntry := func(i int) []byte {
		de := rsrc[224+i*16 : 240+i*16]
		off := binary.LittleEndian.Uint32(de[0:4])
		sz := binary.LittleEndian.Uint32(de[4:8])
		return rsrc[off : off+sz]
	}
	p0 := readEntry(0)
	if !bytes.HasPrefix(p0, []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}) {
		t.Fatal("RT_ICON 1 is not a PNG")
	}
	if cfg, err := png.DecodeConfig(bytes.NewReader(p0)); err != nil || cfg.Width != 256 || cfg.Height != 256 {
		t.Fatalf("RT_ICON 1 PNG config = %+v err=%v", cfg, err)
	}
	wantDIBWidths := []int32{48, 32, 16}
	for i, w := range wantDIBWidths {
		dib := readEntry(i + 1)
		if biSize := binary.LittleEndian.Uint32(dib[0:4]); biSize != 40 {
			t.Fatalf("RT_ICON %d biSize=%d, want 40", i+2, biSize)
		}
		if biW := int32(binary.LittleEndian.Uint32(dib[4:8])); biW != w {
			t.Fatalf("RT_ICON %d biWidth=%d, want %d", i+2, biW, w)
		}
		if biH := int32(binary.LittleEndian.Uint32(dib[8:12])); biH != w*2 {
			t.Fatalf("RT_ICON %d biHeight=%d, want %d", i+2, biH, w*2)
		}
	}
	grp := readEntry(4)
	if len(grp) != 6+4*14 {
		t.Fatalf("RT_GROUP_ICON len=%d, want %d", len(grp), 6+4*14)
	}
	if binary.LittleEndian.Uint16(grp[0:2]) != 0 || binary.LittleEndian.Uint16(grp[2:4]) != 1 || binary.LittleEndian.Uint16(grp[4:6]) != 4 {
		t.Fatalf("GRPICONDIR header mismatch: %x", grp[:6])
	}
	for i, w := range []uint8{0, 48, 32, 16} {
		ent := grp[6+i*14 : 6+(i+1)*14]
		if ent[0] != w || ent[1] != w || binary.LittleEndian.Uint16(ent[12:14]) != uint16(i+1) {
			t.Fatalf("GRPICONDIRENTRY %d mismatch: %x", i, ent)
		}
		if sz := binary.LittleEndian.Uint32(ent[8:12]); sz != uint32(len(readEntry(i))) {
			t.Fatalf("GRPICONDIRENTRY %d dwBytesInRes=%d != %d", i, sz, len(readEntry(i)))
		}
	}
}
