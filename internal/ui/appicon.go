package ui

import (
	"image"

	"claude-tunnel/internal/appicon"
)

// RenderAppIconImage analytically renders the Claude Tunnel / Ternara app icon
// at size×size pixels.
func RenderAppIconImage(size int, fullBleed bool) *image.NRGBA {
	return appicon.RenderAppIconImage(size, fullBleed)
}

// WriteAppIconSet renders all 10 macOS HIG iconset PNGs into dir for iconutil.
func WriteAppIconSet(dir string) error {
	return appicon.WriteAppIconSet(dir)
}

// BuildWindowsIconSYSO returns a 64-bit Windows COFF object (.syso) containing
// the embedded application icon resources for T.exe.
func BuildWindowsIconSYSO() ([]byte, error) {
	return appicon.BuildWindowsIconSYSO()
}
