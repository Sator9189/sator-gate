// mkicons draws SATOR Gate app icons: macOS .iconset, Windows .ico, panel PNG,
// and browser extension icons.
//
//	go run ./tools/mkicons build/icons
package main

import (
	"fmt"
	"image"
	"image/png"
	"os"
	"path/filepath"

	"github.com/sator/sator-gate/internal/ui"
)

func main() {
	out := "build/icons"
	if len(os.Args) > 1 {
		out = os.Args[1]
	}
	set := filepath.Join(out, "SatorGate.iconset")
	must(os.MkdirAll(set, 0o755))
	for _, n := range []int{16, 32, 128, 256, 512} {
		saveImg(filepath.Join(set, fmt.Sprintf("icon_%dx%d.png", n, n)), ui.AppIcon(n))
		saveImg(filepath.Join(set, fmt.Sprintf("icon_%dx%d@2x.png", n, n)), ui.AppIcon(n*2))
	}
	saveImg(filepath.Join(out, "icon-256.png"), ui.AppIcon(256))
	must(os.WriteFile(filepath.Join(out, "sator-gate.ico"),
		ui.ICO(ui.AppIcon(16), ui.AppIcon(32), ui.AppIcon(48), ui.AppIcon(256)), 0o644))

	if len(os.Args) > 2 && os.Args[2] == "--sync-assets" {
		saveImg(filepath.Join("internal", "ui", "panel", "icon.png"), ui.AppIcon(128))
		extIcons := filepath.Join("extension", "icons")
		must(os.MkdirAll(extIcons, 0o755))
		for _, n := range []int{16, 32, 48, 128} {
			saveImg(filepath.Join(extIcons, fmt.Sprintf("icon%d.png", n)), ui.AppIcon(n))
		}
		for _, n := range []int{16, 32} {
			saveImg(filepath.Join(extIcons, fmt.Sprintf("off%d.png", n)), ui.AppIconOff(n))
		}
	}
}

func saveImg(path string, img image.Image) {
	f, err := os.Create(path)
	must(err)
	defer f.Close()
	must(png.Encode(f, img))
}

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
