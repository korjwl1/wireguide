package gui

import (
	"bytes"
	"image"
	"image/color"
	"image/png"
	"log/slog"
	"math"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	wgapp "github.com/korjwl1/wireguide/internal/app"
	"github.com/korjwl1/wireguide/internal/diag"
	"github.com/wailsapp/wails/v3/pkg/application"
	"github.com/wailsapp/wails/v3/pkg/icons"
	"golang.org/x/image/draw"
)

// macOS uses an AppKit template glyph and a separate green connection
// badge, so inactive displays and menu-bar appearance are rendered natively.
// appQuitting latches once the user picks Quit from the tray. Package-level
// (unlike trayManager.quitting, which is per-instance) so the window-show
// retry goroutines in the dock_* files can observe teardown without holding
// a trayManager reference.
var appQuitting atomic.Bool

var (
	trayOnIconDark   []byte // white W + green dot (dark menu bar)
	trayOffIconDark  []byte // white W, no badge
	trayOffIconLight []byte // black W, no badge

	// Windows-only variants rendered from the full app icon (rounded
	// red tile + white W) so the system tray actually shows something
	// visible against light tray backgrounds. macOS keeps the
	// monochrome template above because the menu bar tints icons.
	trayOnIconWindows  []byte // app icon + green dot badge
	trayOffIconWindows []byte // app icon, no badge

	// customTrayIconPNG is the source for color tray and application icons. Set
	// by SetTrayIconPNG before gui.Run; init can't read it because Go
	// runs package init() at load time, well before main wires this up.
	customTrayIconPNG []byte
)

// SetTrayIconPNG hands the GUI package the raw bytes of the source app
// icon (a 1024×1024 RGBA PNG today). main.go embeds the file and calls
// this before invoking Run. An empty source disables custom icon rendering.
func SetTrayIconPNG(b []byte) { customTrayIconPNG = bytes.Clone(b) }

var trayIconsOnce sync.Once

func initializeTrayIcons() {
	trayIconsOnce.Do(func() {
		white := color.NRGBA{255, 255, 255, 255}
		black := color.NRGBA{0, 0, 0, 255}
		trayOnIconDark = buildTrayOnIcon(white)
		trayOffIconDark = buildTrayOffIcon(white)
		trayOffIconLight = buildTrayOffIcon(black)
	})
}

// buildWindowsTrayIcons renders the rounded-red app icon at tray size
// for Windows, optionally with a green dot badge for the "connected"
// state. Called once from gui.Run after SetTrayIconPNG has populated
// the source bytes. Safe to call with an unset source — leaves the
// Windows variants nil and setIconState falls back to its existing
// macOS template path.
//
// We render at 32×32: Windows tray DPI scales icons to fit, and 32 is
// the next sane size up from 16 with enough room for anti-aliasing on
// the rounded corners and the W glyph. The source is downsampled with
// CatmullRom (high-quality bicubic) so the W stays crisp.
func buildWindowsTrayIcons() {
	if len(customTrayIconPNG) == 0 {
		return
	}
	src, err := png.Decode(bytes.NewReader(customTrayIconPNG))
	if err != nil {
		slog.Warn("tray: decode appicon for Windows tray failed", "error", err)
		return
	}

	const trayPx = 32
	// Corner radius chosen to mirror the inner red tile's curve so the
	// rounded outer silhouette and the inner red rounded square sit
	// concentric — that's the "일체감" (unified feel) the user asked for
	// instead of a hard white square framing the red tile.
	const trayCornerRadius = 7
	render := func(withBadge bool) []byte {
		dst := image.NewNRGBA(image.Rect(0, 0, trayPx, trayPx))
		draw.CatmullRom.Scale(dst, dst.Bounds(), src, src.Bounds(), draw.Over, nil)
		// Force-round the outer silhouette. Wails on Windows passes the
		// PNG straight to CreateIconFromResourceEx, which honours alpha,
		// so zeroing the alpha outside the rounded rect guarantees the
		// tray draws a rounded shape — independent of whether the
		// resized appicon happened to leave a few white-ish pixels in
		// the corners from CatmullRom's bleed at the tile edge.
		applyRoundedCorners(dst, trayCornerRadius)
		if withBadge {
			drawGreenBadge(dst)
		}
		var buf bytes.Buffer
		if err := png.Encode(&buf, dst); err != nil {
			slog.Warn("tray: encode Windows tray icon failed", "error", err)
			return nil
		}
		return buf.Bytes()
	}

	trayOffIconWindows = render(false)
	trayOnIconWindows = render(true)
}

// applyRoundedCorners zeros the alpha of pixels that lie outside a
// centered rounded rectangle of the given corner radius. A 1-pixel ring
// at the boundary is set to a fractional alpha proportional to its
// distance from the corner centre so the rounded edge is anti-aliased
// instead of stair-stepped.
//
// This runs AFTER the appicon is composited and is the last step before
// PNG encode — anything we want to keep visible must already be drawn.
func applyRoundedCorners(img *image.NRGBA, radius int) {
	if radius <= 0 {
		return
	}
	b := img.Bounds()
	w, h := b.Dx(), b.Dy()
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			// Identify which corner's circle this pixel belongs to.
			// The "straight edge" interior of the rounded rect needs no
			// mutation — bail early so the inner pixels are untouched.
			var cx, cy int
			switch {
			case x < radius && y < radius:
				cx, cy = radius, radius
			case x >= w-radius && y < radius:
				cx, cy = w-1-radius, radius
			case x < radius && y >= h-radius:
				cx, cy = radius, h-1-radius
			case x >= w-radius && y >= h-radius:
				cx, cy = w-1-radius, h-1-radius
			default:
				continue
			}
			dx, dy := float64(x-cx), float64(y-cy)
			d := math.Sqrt(dx*dx + dy*dy)
			r := float64(radius)
			switch {
			case d > r:
				img.SetNRGBA(x, y, color.NRGBA{})
			case d > r-1:
				// Anti-aliased edge: fade alpha from full at d=r-1 to
				// zero at d=r. Multiply by existing alpha so the
				// underlying icon's own translucency is preserved.
				c := img.NRGBAAt(x, y)
				c.A = uint8(float64(c.A) * (r - d))
				img.SetNRGBA(x, y, c)
			}
		}
	}
}

// drawGreenBadge paints a small green disc in the bottom-left corner of
// img, matching the macOS "connected" badge position. Anti-aliasing is
// a 1-pixel ring at the disc boundary so the badge doesn't look jagged
// at 32×32.
func drawGreenBadge(img *image.NRGBA) {
	b := img.Bounds()
	w, h := b.Dx(), b.Dy()
	// Badge geometry: 7px radius disc, centered ~6px from each edge.
	r := h / 5
	if r < 4 {
		r = 4
	}
	cx, cy := r+1, h-r-1
	green := color.NRGBA{52, 199, 89, 255} // macOS systemGreen
	for y := cy - r - 1; y <= cy+r+1; y++ {
		for x := cx - r - 1; x <= cx+r+1; x++ {
			if x < 0 || y < 0 || x >= w || y >= h {
				continue
			}
			dx, dy := x-cx, y-cy
			d2 := dx*dx + dy*dy
			r2 := r * r
			switch {
			case d2 <= r2:
				img.SetNRGBA(x, y, green)
			case d2 <= (r+1)*(r+1):
				// 1-pixel AA ring: blend by alpha proportional to
				// how far past the disc edge the pixel sits.
				img.SetNRGBA(x, y, color.NRGBA{green.R, green.G, green.B, 128})
			}
		}
	}
}

// trimAndSquare finds the bounding box of non-transparent pixels, crops,
// then centers in a square canvas (max of width/height). Wails forces
// the tray icon to a thickness×thickness square, so providing a square
// image avoids distortion and controls the padding ourselves.
func trimAndSquare(src image.Image) *image.NRGBA {
	b := src.Bounds()
	minX, minY, maxX, maxY := b.Max.X, b.Max.Y, b.Min.X, b.Min.Y
	for y := b.Min.Y; y < b.Max.Y; y++ {
		for x := b.Min.X; x < b.Max.X; x++ {
			_, _, _, a := src.At(x, y).RGBA()
			if a > 0 {
				if x < minX {
					minX = x
				}
				if y < minY {
					minY = y
				}
				if x > maxX {
					maxX = x
				}
				if y > maxY {
					maxY = y
				}
			}
		}
	}
	if maxX < minX {
		return image.NewNRGBA(image.Rect(0, 0, 1, 1))
	}
	cropW := maxX - minX + 1
	cropH := maxY - minY + 1
	// Square canvas: use the larger dimension
	side := cropW
	if cropH > side {
		side = cropH
	}
	dst := image.NewNRGBA(image.Rect(0, 0, side, side))
	offX := (side - cropW) / 2
	offY := (side - cropH) / 2
	for y := 0; y < cropH; y++ {
		for x := 0; x < cropW; x++ {
			dst.Set(x+offX, y+offY, src.At(x+minX, y+minY))
		}
	}
	return dst
}

// trayGlyph crops the W out of Wails' template icon for the menu bar. The
// canvas is cropped by trimAndSquare before the faint outline is removed, so
// the W keeps the size and padding it has always had.
func trayGlyph(base image.Image) *image.NRGBA {
	glyph := trimAndSquare(base)
	clearFaintFrame(glyph)
	normalizeAlpha(glyph)
	return glyph
}

// clearFaintFrame zeroes every pixel outside the glyph proper. Wails'
// DefaultMacTemplateIcon.png draws a faint rounded-square outline (alpha
// 7–26 of 255) around the W; keeping that alpha is the "low opacity box"
// around the menu-bar icon reported in issue #45. The glyph's solid body is
// ~225 alpha, so its bounding box is found from clearly opaque pixels and
// grown by a 2px margin to keep the W's own anti-aliased edge (the outline
// sits at least 5px further out).
func clearFaintFrame(img *image.NRGBA) {
	const solidAlpha = 32
	const margin = 2
	b := img.Bounds()
	minX, minY, maxX, maxY := b.Max.X, b.Max.Y, b.Min.X-1, b.Min.Y-1
	for y := b.Min.Y; y < b.Max.Y; y++ {
		for x := b.Min.X; x < b.Max.X; x++ {
			if img.NRGBAAt(x, y).A >= solidAlpha {
				minX, minY = min(minX, x), min(minY, y)
				maxX, maxY = max(maxX, x), max(maxY, y)
			}
		}
	}
	if maxX < minX {
		return
	}
	keep := image.Rect(minX-margin, minY-margin, maxX+margin+1, maxY+margin+1)
	for y := b.Min.Y; y < b.Max.Y; y++ {
		for x := b.Min.X; x < b.Max.X; x++ {
			if !image.Pt(x, y).In(keep) {
				img.SetNRGBA(x, y, color.NRGBA{})
			}
		}
	}
}

// normalizeAlpha scales the glyph to full strength. The source W is only
// ~88% opaque, and the menu bar uses template alpha as coverage, so it would
// otherwise look dimmer than every neighbouring icon.
func normalizeAlpha(img *image.NRGBA) {
	b := img.Bounds()
	var maxA uint8
	for y := b.Min.Y; y < b.Max.Y; y++ {
		for x := b.Min.X; x < b.Max.X; x++ {
			maxA = max(maxA, img.NRGBAAt(x, y).A)
		}
	}
	if maxA == 0 {
		return
	}
	for y := b.Min.Y; y < b.Max.Y; y++ {
		for x := b.Min.X; x < b.Max.X; x++ {
			c := img.NRGBAAt(x, y)
			if c.A != 0 {
				c.A = uint8(min(255, int(c.A)*255/int(maxA)))
				img.SetNRGBA(x, y, c)
			}
		}
	}
}

// buildTrayOnIcon composites a W glyph (in wColor) with a green dot badge
// at the bottom-left — the "connected" state. wColor should be white for
// dark menu bars and black for light menu bars; the dot stays green in
// both variants (the whole point of using non-template icons).
func buildTrayOnIcon(wColor color.NRGBA) []byte {
	base, err := png.Decode(bytes.NewReader(icons.SystrayMacTemplate))
	if err != nil {
		slog.Warn("failed to decode base tray icon, using unmodified", "error", err)
		return icons.SystrayMacTemplate
	}

	trimmed := trayGlyph(base)
	bounds := trimmed.Bounds()

	// Re-tint: replace black pixels with wColor, preserving alpha.
	for y := bounds.Min.Y; y < bounds.Max.Y; y++ {
		for x := bounds.Min.X; x < bounds.Max.X; x++ {
			_, _, _, a := trimmed.At(x, y).RGBA()
			if a > 0 {
				trimmed.SetNRGBA(x, y, color.NRGBA{
					R: wColor.R,
					G: wColor.G,
					B: wColor.B,
					A: uint8(a >> 8),
				})
			}
		}
	}

	// Green badge: bottom-left corner.
	w, h := bounds.Dx(), bounds.Dy()
	cx, cy, r := w/5, h-h/5, h/8
	if r < 3 {
		r = 3
	}
	green := color.NRGBA{52, 199, 89, 255} // macOS systemGreen
	for y := cy - r; y <= cy+r; y++ {
		for x := cx - r; x <= cx+r; x++ {
			dx, dy := x-cx, y-cy
			if dx*dx+dy*dy <= r*r && x >= 0 && y >= 0 && x < w && y < h {
				trimmed.SetNRGBA(x, y, green)
			}
		}
	}

	var buf bytes.Buffer
	if err := png.Encode(&buf, trimmed); err != nil {
		slog.Warn("failed to encode tray-on icon, using unmodified", "error", err)
		return icons.SystrayMacTemplate
	}
	return buf.Bytes()
}

// buildTrayOffIcon renders the W glyph in wColor with no badge — the
// disconnected state.
func buildTrayOffIcon(wColor color.NRGBA) []byte {
	base, err := png.Decode(bytes.NewReader(icons.SystrayMacTemplate))
	if err != nil {
		slog.Warn("failed to decode base tray icon, using unmodified", "error", err)
		return icons.SystrayMacTemplate
	}

	trimmed := trayGlyph(base)
	bounds := trimmed.Bounds()

	for y := bounds.Min.Y; y < bounds.Max.Y; y++ {
		for x := bounds.Min.X; x < bounds.Max.X; x++ {
			_, _, _, a := trimmed.At(x, y).RGBA()
			if a > 0 {
				trimmed.SetNRGBA(x, y, color.NRGBA{
					R: wColor.R,
					G: wColor.G,
					B: wColor.B,
					A: uint8(a >> 8),
				})
			}
		}
	}

	var buf bytes.Buffer
	if err := png.Encode(&buf, trimmed); err != nil {
		slog.Warn("failed to encode tray-off icon, using unmodified", "error", err)
		return icons.SystrayMacTemplate
	}
	return buf.Bytes()
}

// trayManager owns the system tray menu and its visual state.
//
// There are TWO update paths, intentionally separate:
//
//  1. setIconState(activeName) — cheap, called from the status event stream
//     every second. Only touches label + tooltip. NO IPC, NO disk I/O, so it
//     never blocks the event loop goroutine.
//
//  2. rebuildMenu() — expensive, rebuilds the full tunnel list in the menu.
//     Called only on user actions that change the list (add, delete, rename)
//     or on explicit refresh after connect/disconnect finishes.
//
// The previous design called the full rebuildMenu on every status event and
// did an IPC round-trip to the helper inside ListTunnels — that blocked the
// event stream, making the UI feel sluggish under a 1 Hz status broadcast.
type trayManager struct {
	app            *application.App
	win            *application.WebviewWindow
	tray           *application.SystemTray
	svc            *wgapp.TunnelService
	doShutdown     func()
	connectionIcon *connectionIcon

	indicatorMu   sync.Mutex // serializes cached state with native icon updates
	mu            sync.Mutex
	activeTunnels map[string]bool // cached from status events
	hasHandshake  map[string]bool // per-tunnel handshake status
	rebuildTimer  *time.Timer     // debounce timer for rebuildMenu
	// menu is the ONE Menu object backing the tray for the app's whole
	// lifetime. rebuildMenu clears and refills it in place instead of
	// creating a fresh Menu: Wails reuses the same NSMenu instance on
	// Update(), and AppKit live-updates a menu that is currently open —
	// swapping in a new NSMenu (the old design) left an open menu
	// showing stale connection glyphs until dismissed, and leaked the
	// replaced NSMenu on every rebuild. Guarded by rebuildMu.
	menu *application.Menu
	// rebuildMu serialises rebuildMenu calls so two concurrent rebuilds
	// can't interleave their ListTunnelsLocal snapshot and SetMenu —
	// rebuilds are sub-ms so queued callers never wait meaningfully.
	rebuildMu sync.Mutex
	// quitting flips to true the moment Quit is clicked. Both the
	// debounce AfterFunc and the rebuildMenu body short-circuit when
	// set, so a late-firing timer can't call SetMenu on a tray that
	// has already been Destroy()'d.
	quitting atomic.Bool
}

// quitApp is the single, platform-independent app teardown: stop the tray
// rebuild machinery, run doShutdown (which disconnects tunnels and stops the
// helper), then terminate. It backs both the tray's Quit item and
// `wireguide ctl stop`, which reaches it via the helper's EventQuit
// broadcast — so both routes leave exactly the same state behind.
//
// Safe to call more than once: doShutdown is guarded by a sync.Once and the
// quit flags are idempotent.
func (t *trayManager) quitApp() {
	// Latch the quit flag BEFORE Destroy so any in-flight debounce
	// timer that fires between here and the AfterFunc cancel will
	// see it and bail. Then stop the timer explicitly to prevent
	// the goroutine from running at all in the common case.
	t.quitting.Store(true)
	appQuitting.Store(true)
	t.mu.Lock()
	if t.rebuildTimer != nil {
		t.rebuildTimer.Stop()
		t.rebuildTimer = nil
	}
	t.mu.Unlock()
	t.doShutdown()
	if runtime.GOOS == "darwin" {
		destroyNativeTray()
	} else {
		t.tray.Destroy()
	}
	t.app.Quit()
}

func newTrayManager(app *application.App, win *application.WebviewWindow, tray *application.SystemTray, svc *wgapp.TunnelService, doShutdown func()) *trayManager {
	t := &trayManager{
		app:        app,
		win:        win,
		tray:       tray,
		svc:        svc,
		doShutdown: doShutdown,
	}
	return t
}

// initialBuild creates the native macOS status item before filling its
// persistent menu; other platforms use the Wails tray.
func (t *trayManager) initialBuild() {
	if runtime.GOOS == "darwin" {
		createNativeTray(trayOffIconLight, t.handleNativeTrayAction)
	}
	t.rebuildMenu()
}

// setIconState swaps the tray ICON (not a text label) based on connection
// state, and updates the tooltip. Called from the status event stream, so
// it must stay O(1) — no IPC, no disk I/O.
//
//	disconnected → W glyph (white on dark menu bars, black on light)
//	connected    → same W with a green dot badge
func (t *trayManager) setIconState(activeNames []string, handshakeMap map[string]bool) {
	t.indicatorMu.Lock()
	defer t.indicatorMu.Unlock()
	if t.quitting.Load() {
		return
	}
	newSet := make(map[string]bool, len(activeNames))
	for _, n := range activeNames {
		newSet[n] = true
	}

	t.mu.Lock()
	prev := t.activeTunnels
	prevHandshake := t.hasHandshake
	prevAnyConnected := len(prev) > 0
	t.activeTunnels = newSet
	t.hasHandshake = handshakeMap
	t.mu.Unlock()

	anyConnected := len(activeNames) > 0
	if t.connectionIcon != nil {
		t.connectionIcon.SetConnected(anyConnected)
	}

	// Compute "did the active-set change" up front so we can both
	// (a) gate the SetIcon/SetTooltip cgo calls (they're cheap but
	// at 1Hz they add up) and (b) reuse the result for the menu
	// rebuild gate below.
	activeChanged := prevAnyConnected != anyConnected || len(prev) != len(newSet)
	if !activeChanged {
		for k := range prev {
			if !newSet[k] {
				activeChanged = true
				break
			}
		}
	}

	if activeChanged {
		onIcon, offIcon := trayOnIconDark, trayOffIconDark
		if (runtime.GOOS == "windows" || runtime.GOOS == "linux") && len(trayOnIconWindows) > 0 {
			// Use the rounded-red app-icon variants on Windows and Linux so
			// the tray icon stands out against light system-tray backgrounds.
			onIcon, offIcon = trayOnIconWindows, trayOffIconWindows
		}
		if anyConnected {
			if runtime.GOOS == "darwin" {
				setNativeTrayConnected(true)
			} else {
				t.tray.SetIcon(onIcon)
			}
			tooltip := "WireGuide — " + strings.Join(activeNames, ", ")
			t.setTooltip(tooltip)
		} else {
			if runtime.GOOS == "darwin" || ((runtime.GOOS == "windows" || runtime.GOOS == "linux") && len(offIcon) > 0) {
				if runtime.GOOS == "darwin" {
					setNativeTrayConnected(false)
				} else {
					t.tray.SetIcon(offIcon)
				}
			}
			t.setTooltip("WireGuide")
		}
		if runtime.GOOS != "darwin" {
			if anyConnected {
				t.tray.SetLabel("WireGuide ●")
			} else {
				t.tray.SetLabel("WireGuide")
			}
		}
	} else if anyConnected {
		// Active names may have reordered without count changing.
		// Refresh tooltip only when names differ from last broadcast.
		newTooltip := "WireGuide — " + strings.Join(activeNames, ", ")
		t.setTooltip(newTooltip)
	}

	// Rebuild menu if active set changed OR if handshake state changed for
	// any active tunnel (◐ → ● flip without a connect/disconnect event).
	// Reuse activeChanged from the SetIcon gate above; only check
	// handshake transitions if the active-set itself didn't change.
	changed := activeChanged
	if !changed {
		for name := range newSet {
			if handshakeMap[name] != prevHandshake[name] {
				changed = true
				break
			}
		}
	}
	if changed {
		t.scheduleRebuild()
	}
}

// scheduleRebuild debounces rebuildMenu calls — multiple triggers within 100ms
// are coalesced into a single rebuild.
func (t *trayManager) scheduleRebuild() {
	if t.quitting.Load() {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.rebuildTimer != nil {
		t.rebuildTimer.Stop()
	}
	t.rebuildTimer = time.AfterFunc(100*time.Millisecond, func() {
		if t.quitting.Load() {
			return
		}
		t.rebuildMenu()
	})
}

// rebuildMenu reconstructs the whole tray menu: tunnel list, Show Window,
// Quit. Uses ListTunnelsLocal (disk only, no IPC) + the cached activeTunnel
// for connected-state glyphs. Safe to invoke from any goroutine.
func (t *trayManager) rebuildMenu() {
	if t.quitting.Load() {
		return
	}
	t.rebuildMu.Lock()
	defer t.rebuildMu.Unlock()
	// Re-check quitting after acquiring the lock — Quit may have run
	// while a queued rebuild was waiting.
	if t.quitting.Load() {
		return
	}

	labels := t.labels()
	tunnels, err := t.svc.ListTunnelsLocal()
	if err != nil {
		slog.Debug("tray: list tunnels failed", "error", err)
	}

	// Snapshot both maps under a single lock so the active set we
	// render and the handshake bits we render are consistent — a
	// concurrent setIconState was previously able to swap activeTunnels
	// between the two reads, leading to "connected but no handshake
	// glyph" flickers.
	t.mu.Lock()
	activeSet := t.activeTunnels
	hsMap := t.hasHandshake
	t.mu.Unlock()

	if runtime.GOOS == "darwin" {
		rows := []nativeTrayItem{{Title: "WireGuide"}, {Separator: true}}
		for _, tun := range tunnels {
			glyph := "○ "
			if activeSet[tun.Name] {
				glyph = "◐ "
				if hsMap[tun.Name] {
					glyph = "● "
				}
			}
			rows = append(rows, nativeTrayItem{Title: glyph + tun.Name, Action: "tunnel:" + tun.Name, Enabled: true})
		}
		rows = append(rows, nativeTrayItem{Separator: true}, nativeTrayItem{Title: labels.show, Action: "show", Enabled: true}, nativeTrayItem{Separator: true}, nativeTrayItem{Title: labels.quit, Action: "quit", Enabled: true})
		setNativeTrayMenu(rows)
		return
	}
	// Refill the single persistent Menu in place (see the menu field
	// doc): Wails reuses its NSMenu on Update(), and AppKit live-updates
	// an NSMenu that is currently open — creating a fresh Menu here left
	// an open tray menu showing stale glyphs until dismissed.
	created := t.menu == nil
	if created {
		t.menu = t.app.NewMenu()
	} else {
		t.menu.Clear()
	}
	m := t.menu
	m.Add("WireGuide").SetEnabled(false)
	m.AddSeparator()

	for _, tun := range tunnels {
		tun := tun // loop-var capture
		connected := activeSet[tun.Name]
		label := "○ " + tun.Name
		if connected && hsMap[tun.Name] {
			label = "● " + tun.Name // connected + handshake
		} else if connected {
			label = "◐ " + tun.Name // connected, no handshake
		}
		tunName := tun.Name
		m.Add(label).OnClick(func(ctx *application.Context) {
			t.mu.Lock()
			isActive := t.activeTunnels[tunName]
			t.mu.Unlock()
			if isActive {
				if err := t.svc.DisconnectTunnel(tunName); err != nil {
					slog.Warn("tray disconnect failed", "tunnel", tunName, "error", err)
				}
			} else {
				if err := t.connect(tunName); err != nil {
					slog.Warn("tray connect failed", "tunnel", tunName, "error", err)
				}
			}
		})
	}
	m.AddSeparator()
	m.Add(labels.show).OnClick(func(ctx *application.Context) {
		showDock()
	})
	m.AddSeparator()
	m.Add(labels.quit).OnClick(func(ctx *application.Context) {
		t.quitApp()
	})
	if created || runtime.GOOS == "windows" {
		// Windows must go through SetMenu on EVERY rebuild: the tray popup
		// is a separate PopupMenu that only SetMenu reconstructs, while
		// Menu.Update() refreshes a window-menu impl the popup never reads —
		// so refilled items (connection glyphs) stayed invisible forever.
		t.tray.SetMenu(m) // runs m.Update() and caches the NSMenu
	} else {
		// macOS: in-place refresh of the same NSMenu — live even while
		// open, and repeated SetMenu there leaked the replaced NSMenu.
		m.Update()
	}
}

func (t *trayManager) setTooltip(text string) {
	if runtime.GOOS == "darwin" {
		setNativeTrayTooltip(text)
	} else {
		t.tray.SetTooltip(text)
	}
}

func (t *trayManager) handleNativeTrayAction(action string) {
	if t.quitting.Load() {
		return
	}
	switch action {
	case "show":
		showDock()
	case "quit":
		t.quitApp()
	default:
		name, ok := strings.CutPrefix(action, "tunnel:")
		if !ok {
			return
		}
		t.mu.Lock()
		active := t.activeTunnels[name]
		t.mu.Unlock()
		var err error
		if active {
			err = t.svc.DisconnectTunnel(name)
		} else {
			err = t.connect(name)
		}
		if err != nil {
			slog.Warn("tray tunnel action failed", "tunnel", name, "error", err)
		}
	}
}

// ConnectRequestEvent asks the window to connect a tunnel through its own
// connect flow (conflict check and warning dialog).
type ConnectRequestEvent struct {
	TunnelName string `json:"tunnel_name"`
}

// connect is the tray's Connect: the same conflict check the window runs
// first. The tray cannot show the warning dialog, so a tunnel with route or
// shared-Address conflicts is handed to the window, which re-checks and
// asks; without conflicts it connects directly as before.
func (t *trayManager) connect(name string) error {
	return trayConnect(name, t.svc.CheckConflicts, t.svc.Connect, func(name string) {
		showDock()
		t.app.Event.Emit("connect_request", ConnectRequestEvent{TunnelName: name})
	})
}

// trayConnect connects name unless check reports conflicts, in which case
// it calls handoff instead. A failed check does not block the connect,
// matching the window (CheckConflicts itself already treats a failed scan
// as no conflict).
func trayConnect(name string, check func(string) ([]diag.ConflictInfo, error), connect func(string) error, handoff func(string)) error {
	if conflicts, err := check(name); err == nil && len(conflicts) > 0 {
		slog.Info("tray connect has conflicts; asking in the window", "tunnel", name, "conflicts", len(conflicts))
		handoff(name)
		return nil
	}
	return connect(name)
}
