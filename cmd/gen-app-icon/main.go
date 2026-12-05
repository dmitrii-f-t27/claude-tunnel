// Command gen-app-icon generates the macOS AppIcon.iconset PNG directory or
// Windows x64 COFF resource object (.syso) using internal/ui's pure-Go renderer.
package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"claude-tunnel/internal/appicon"
)

func main() {
	iconsetDir := flag.String("iconset", "", "output directory for macOS AppIcon.iconset PNG files")
	winSyso := flag.String("win-syso", "", "output path for Windows amd64 COFF .syso resource file")
	flag.Parse()

	if *iconsetDir == "" && *winSyso == "" {
		fmt.Fprintln(os.Stderr, "usage: gen-app-icon [-iconset <dir>] [-win-syso <path>]")
		os.Exit(2)
	}
	if *iconsetDir != "" {
		if err := appicon.WriteAppIconSet(*iconsetDir); err != nil {
			fmt.Fprintf(os.Stderr, "gen-app-icon: %v\n", err)
			os.Exit(1)
		}
	}
	if *winSyso != "" {
		syso, err := appicon.BuildWindowsIconSYSO()
		if err != nil {
			fmt.Fprintf(os.Stderr, "gen-app-icon: %v\n", err)
			os.Exit(1)
		}
		if err := os.MkdirAll(filepath.Dir(*winSyso), 0o755); err != nil {
			fmt.Fprintf(os.Stderr, "gen-app-icon: %v\n", err)
			os.Exit(1)
		}
		if err := os.WriteFile(*winSyso, syso, 0o644); err != nil {
			fmt.Fprintf(os.Stderr, "gen-app-icon: %v\n", err)
			os.Exit(1)
		}
	}
}
