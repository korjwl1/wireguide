package gui

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/korjwl1/wireguide/internal/ipc"
	"github.com/korjwl1/wireguide/internal/logfmt"
	"github.com/wailsapp/wails/v3/pkg/application"
)

// guiLogHandler chains to a stderr handler AND emits a Wails "log" event
// for every record. The frontend LogViewer subscribes to that event, so
// anything the GUI slogs (Wails bootstrap, helper lifecycle monitor,
// event bridge, etc) shows up in the viewer alongside the helper's
// forwarded records.
//
// Level is controlled by a shared slog.LevelVar. SetLogLevel writes to it
// and the change takes effect immediately for subsequent records. Info
// by default.
type guiLogHandler struct {
	levelVar *slog.LevelVar
	stderr   slog.Handler
	// state is shared by every handler derived with WithAttrs/WithGroup,
	// so binding the app once reaches loggers created before the bind.
	state *guiLogState

	// groups is the WithGroup prefix ("g1.g2.") for attrs added after it;
	// attrs is the pre-rendered WithAttrs text (" g1.k=v ..."). The
	// viewer line is flat, so a group shows as dotted key prefixes, the
	// same way the text handler writes to stderr.
	groups string
	attrs  string
}

// guiLogState is where viewer entries go: emit once the Wails app is bound,
// pending before that.
type guiLogState struct {
	mu   sync.Mutex
	emit func(ipc.LogEntry) // nil before Wails finishes bootstrap
	// pending buffers records emitted before bindAppToLogHandler so
	// the user-visible log viewer doesn't miss the entire bootstrap
	// (helper spawn, ensureHelper, version checks). Flushed on bind;
	// capped at pendingCap to avoid unbounded growth if Wails fails
	// to bootstrap entirely.
	pending []ipc.LogEntry
}

// pendingCap is the maximum number of pre-Wails-bind log entries we
// retain. Bootstrap on a slow disk + verbose DEBUG level can emit
// several hundred entries (helper spawn, version probe, plist drift
// check, IPC handshake, initial status fetch) — 200 was too tight and
// silently dropped the tail. 1000 covers worst-case verbose paths with
// minimal memory impact (each LogEntry ~150 bytes → ~150 KB ceiling).
const pendingCap = 1000

var guiLogLevel = new(slog.LevelVar)

// guiLogRef is shared so bindAppToLogHandler can wire up the Wails app
// after bootstrap finishes. Until then, viewer entries are buffered in
// its state's pending list.
var (
	guiLogRefMu sync.Mutex
	guiLogRef   *guiLogHandler
)

// installGUILogHandler builds the handler and installs it as slog default.
// Call before the first slog record you want captured.
func installGUILogHandler() {
	stderr := slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{
		Level:     guiLogLevel,
		AddSource: true,
	})
	h := newGUILogHandler(guiLogLevel, stderr)
	guiLogRefMu.Lock()
	guiLogRef = h
	guiLogRefMu.Unlock()
	slog.SetDefault(slog.New(h))
}

func newGUILogHandler(levelVar *slog.LevelVar, stderr slog.Handler) *guiLogHandler {
	return &guiLogHandler{levelVar: levelVar, stderr: stderr, state: &guiLogState{}}
}

// bindAppToLogHandler tells the handler about the Wails app so subsequent
// records can be emitted as events. Called from gui.Run right after
// application.New. Flushes any records buffered before bind so the
// log viewer can display the bootstrap diagnostics.
func bindAppToLogHandler(app *application.App) {
	guiLogRefMu.Lock()
	defer guiLogRefMu.Unlock()
	if guiLogRef == nil {
		return
	}
	guiLogRef.state.bind(func(entry ipc.LogEntry) { app.Event.Emit("log", entry) })
}

// bind starts emitting entries and replays the ones buffered before it.
func (s *guiLogState) bind(emit func(ipc.LogEntry)) {
	s.mu.Lock()
	s.emit = emit
	pending := s.pending
	s.pending = nil
	s.mu.Unlock()
	for _, entry := range pending {
		emit(entry)
	}
}

// send emits entry, or buffers it while the app is not bound yet.
func (s *guiLogState) send(entry ipc.LogEntry) {
	s.mu.Lock()
	emit := s.emit
	if emit == nil && len(s.pending) < pendingCap {
		s.pending = append(s.pending, entry)
	}
	s.mu.Unlock()
	if emit != nil {
		emit(entry)
	}
}

// setGUILogLevel updates the threshold for both stderr and the Wails
// broadcast. Mirrors the helper-side SetLogLevel behaviour.
func setGUILogLevel(level string) {
	guiLogLevel.Set(parseGUILevel(level))
}

func parseGUILevel(s string) slog.Level {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "debug":
		return slog.LevelDebug
	case "warn", "warning":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}

func (h *guiLogHandler) Enabled(_ context.Context, l slog.Level) bool {
	return l >= h.levelVar.Level()
}

func (h *guiLogHandler) Handle(ctx context.Context, r slog.Record) error {
	_ = h.stderr.Handle(ctx, r)

	// WithAttrs-captured attrs first, then record-local attrs.
	var b strings.Builder
	b.WriteString(r.Message)
	b.WriteString(h.attrs)
	r.Attrs(func(a slog.Attr) bool {
		logfmt.AppendAttr(&b, h.groups, a)
		return true
	})
	if r.PC != 0 {
		fs := runtime.CallersFrames([]uintptr{r.PC})
		if frame, _ := fs.Next(); frame.File != "" {
			fmt.Fprintf(&b, " source=%s:%d", filepath.Base(frame.File), frame.Line)
		}
	}

	entry := ipc.LogEntry{
		Level:   strings.ToLower(r.Level.String()),
		Source:  "gui",
		Message: b.String(),
	}
	if !r.Time.IsZero() {
		entry.Time = r.Time.UTC().Format(time.RFC3339Nano)
	}
	h.state.send(entry)
	return nil
}

func (h *guiLogHandler) clone() *guiLogHandler {
	c := *h
	return &c
}

func (h *guiLogHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	if len(attrs) == 0 {
		return h
	}
	c := h.clone()
	c.stderr = h.stderr.WithAttrs(attrs)
	var b strings.Builder
	b.WriteString(h.attrs)
	for _, a := range attrs {
		logfmt.AppendAttr(&b, h.groups, a)
	}
	c.attrs = b.String()
	return c
}

func (h *guiLogHandler) WithGroup(name string) slog.Handler {
	if name == "" {
		return h
	}
	c := h.clone()
	c.stderr = h.stderr.WithGroup(name)
	c.groups = h.groups + name + "."
	return c
}
