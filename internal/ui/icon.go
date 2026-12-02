package ui

import (
	"bytes"
	"encoding/binary"
	"image"
	"image/color"
	"image/png"
	"math"
	"sync"

	"golang.org/x/image/font"
	"golang.org/x/image/font/gofont/gobold"
	"golang.org/x/image/font/opentype"
	"golang.org/x/image/math/fixed"

	"github.com/sator/sator-gate/internal/guard"
)

// Tone is the colour of the icon.
type Tone int

const (
	Gray Tone = iota
	Green
	Amber
	Red
)

// tones are the SATOR status colours, deep enough for white text on the
// Windows and Linux tray tile.
var tones = map[Tone]color.NRGBA{
	Gray:  {0x8a, 0x93, 0xa3, 0xff},
	Green: {0x23, 0x88, 0x5a, 0xff},
	Amber: {0xc2, 0x7a, 0x12, 0xff},
	Red:   {0xc2, 0x35, 0x2b, 0xff},
}

// barTones are the gate doors in the macOS menu bar: brighter, because the bar
// may be light or dark and the doors must read on both.
var barTones = map[Tone]color.NRGBA{
	Gray:  {0x9a, 0xa3, 0xb2, 0xff},
	Green: {0x2f, 0xa8, 0x6a, 0xff},
	Amber: {0xe0, 0x9a, 0x1f, 0xff},
	Red:   {0xe0, 0x4a, 0x3f, 0xff},
}

func ToneOf(s guard.Snapshot) Tone {
	if s.Paused() {
		return Gray
	}
	switch s.Status {
	case guard.OK:
		return Green
	case guard.Suspect:
		return Amber
	case guard.Blocked:
		return Red
	}
	return Gray
}

// coverage of a pixel by an anti-aliased rounded rectangle (r = corner radius).
func roundRectAlpha(x, y, w, h, r float64) float64 {
	cx := math.Max(math.Max(r-x, x-(w-r)), 0)
	cy := math.Max(math.Max(r-y, y-(h-r)), 0)
	d := math.Hypot(cx, cy) - r
	return math.Min(math.Max(0.5-d, 0), 1)
}

func fill(img *image.NRGBA, c color.NRGBA, alpha func(x, y float64) float64) {
	b := img.Bounds()
	for y := b.Min.Y; y < b.Max.Y; y++ {
		for x := b.Min.X; x < b.Max.X; x++ {
			a := alpha(float64(x)+0.5, float64(y)+0.5)
			if a > 0 {
				cc := c
				cc.A = uint8(float64(c.A) * a)
				img.SetNRGBA(x, y, cc)
			}
		}
	}
}

// MenuGlyph is the macOS menu bar icon: the pixel castle gate, doors in the
// status colour. 13 × 13 cells of 2 px in a 32 px square (16 pt at @2x).
func MenuGlyph(t Tone) []byte {
	const n, cell = 32, 2
	img := image.NewNRGBA(image.Rect(0, 0, n, n))
	frame := color.NRGBA{0x32, 0x74, 0xea, 0xff}
	paintCells(img, gateSmall, 3, 3, cell, frame, barTones[t])
	return pngBytes(img)
}

var (
	faceMu sync.Mutex
	faces  = map[float64]font.Face{}
)

func face(size float64) font.Face {
	faceMu.Lock()
	defer faceMu.Unlock()
	if f, ok := faces[size]; ok {
		return f
	}
	ft, _ := opentype.Parse(gobold.TTF)
	f, _ := opentype.NewFace(ft, &opentype.FaceOptions{Size: size, DPI: 72, Hinting: font.HintingFull})
	faces[size] = f
	return f
}

// Badge is the tray icon on Windows and Linux: a coloured tile with the country code,
// so the country is visible at a glance even without a menu bar title.
func Badge(t Tone, cc string, n int) *image.NRGBA {
	img := image.NewNRGBA(image.Rect(0, 0, n, n))
	fn := float64(n)
	fill(img, tones[t], func(x, y float64) float64 { return roundRectAlpha(x, y, fn, fn, fn*0.22) })
	if len(cc) != 2 {
		// No country yet: a white dot in the middle.
		fill(img, color.NRGBA{255, 255, 255, 255}, func(x, y float64) float64 {
			d := math.Hypot(x-fn/2, y-fn/2) - fn*0.16
			return math.Min(math.Max(0.5-d, 0), 1)
		})
		return img
	}
	f := face(fn * 0.62)
	adv := font.MeasureString(f, cc)
	m := f.Metrics()
	x := (fixed.I(n) - adv) / 2
	y := (fixed.I(n) + m.Ascent - m.Descent) / 2
	d := &font.Drawer{Dst: img, Src: image.NewUniform(color.White), Face: f, Dot: fixed.Point26_6{X: x, Y: y}}
	d.DrawString(cc)
	return img
}

func pngBytes(img image.Image) []byte {
	var b bytes.Buffer
	_ = png.Encode(&b, img)
	return b.Bytes()
}

// ICO packs PNG images into a .ico file (supported since Windows Vista).
func ICO(imgs ...*image.NRGBA) []byte {
	var hdr, body bytes.Buffer
	binary.Write(&hdr, binary.LittleEndian, [3]uint16{0, 1, uint16(len(imgs))})
	offset := 6 + 16*len(imgs)
	for _, img := range imgs {
		p := pngBytes(img)
		w := img.Bounds().Dx()
		if w >= 256 {
			w = 0
		}
		binary.Write(&hdr, binary.LittleEndian, struct {
			W, H, Colors, Reserved uint8
			Planes, BPP            uint16
			Size, Offset           uint32
		}{uint8(w), uint8(w), 0, 0, 1, 32, uint32(len(p)), uint32(offset)})
		body.Write(p)
		offset += len(p)
	}
	return append(hdr.Bytes(), body.Bytes()...)
}

// The SATOR Gate mark, drawn by cells like the SatorSport sprites: two thin
// towers with battlements and a wide pair of doors. "#" is the frame (brand
// blue), "*" the doors (status colour), "." empty. The doors are the point:
// they carry the colour, so they take most of the mark.
var gateBig = []string{
	"##.##.##.##.##.##.##.##",
	"##.##.##.##.##.##.##.##",
	"#######################",
	"#######################",
	"#######################",
	"####*******.*******####",
	"####*******.*******####",
	"#..#*******.*******#..#",
	"#..#*******.*******#..#",
	"#..#...............#..#",
	"####*******.*******####",
	"####*******.*******####",
	"####*******.*******####",
	"####*******.*******####",
	"####...............####",
	"####*******.*******####",
	"####*******.*******####",
	"####*******.*******####",
	"####*******.*******####",
	"####*******.*******####",
}

// gateSmall is the same gate for 16-32 px: same split and two cross bands.
var gateSmall = []string{
	"##.##.#.##.##",
	"#############",
	"##****.****##",
	"##****.****##",
	"##****.****##",
	"##.........##",
	"##****.****##",
	"##****.****##",
	"##****.****##",
	"##.........##",
	"##****.****##",
	"##****.****##",
	"##****.****##",
}

func paintCells(img *image.NRGBA, grid []string, ox, oy, cell int, frame, doors color.NRGBA) {
	for y, row := range grid {
		for x, ch := range row {
			var c color.NRGBA
			switch ch {
			case '#':
				c = frame
			case '*':
				c = doors
			default:
				continue
			}
			for j := 0; j < cell; j++ {
				for i := 0; i < cell; i++ {
					img.SetNRGBA(ox+x*cell+i, oy+y*cell+j, c)
				}
			}
		}
	}
}

// Brand colours of the mark. Fixed: the theme does not repaint the brand.
var (
	tileSky   = color.NRGBA{0xdf, 0xea, 0xfd, 0xff}
	tileOff   = color.NRGBA{0xe6, 0xe8, 0xec, 0xff}
	gateBlue  = color.NRGBA{0x15, 0x60, 0xe0, 0xff}
	gateMuted = color.NRGBA{0x6b, 0x74, 0x84, 0xff}
)

// AppIcon is the SATOR Gate icon: the pixel castle gate on a sky tile, doors
// green (a calm, protected gate).
func AppIcon(n int) *image.NRGBA {
	return renderGateIcon(n, true)
}

// AppIconOff draws the inactive (grey) variant for the browser extension.
func AppIconOff(n int) *image.NRGBA {
	return renderGateIcon(n, false)
}

func renderGateIcon(n int, active bool) *image.NRGBA {
	img := image.NewNRGBA(image.Rect(0, 0, n, n))
	fn := float64(n)
	tile, frame, doors := tileSky, gateBlue, tones[Green]
	if !active {
		tile, frame, doors = tileOff, gateMuted, tones[Gray]
	}
	// macOS icon grid: the tile leaves a margin; tiny sizes use the whole square.
	m := fn * 0.09
	if n <= 32 {
		m = 0
	}
	fill(img, tile, func(x, y float64) float64 {
		return roundRectAlpha(x-m, y-m, fn-2*m, fn-2*m, (fn-2*m)*0.225)
	})
	grid := gateBig
	share := 0.62
	if n < 64 {
		grid, share = gateSmall, 0.78
	}
	gw, gh := len(grid[0]), len(grid)
	// Whole pixels per cell keep the edge crisp; the mark is centred on the tile.
	cell := int(fn*share/float64(gw) + 0.5)
	for cell > 1 && gw*cell > n {
		cell--
	}
	if cell < 1 {
		cell = 1
	}
	ox := (n - gw*cell) / 2
	oy := (n-gh*cell)/2 + cell/2
	paintCells(img, grid, ox, oy, cell, frame, doors)
	return img
}
