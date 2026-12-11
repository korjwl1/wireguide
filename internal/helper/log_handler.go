package helper

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/korjwl1/wireguide/internal/ipc"
	"github.com/korjwl1/wireguide/internal/logrotate"
)

// helperLogFile returns the rotating log file the helper writes slog output
// to, or "" when the helper should keep writing to stderr. macOS always
// rotates /var/log/wireguide-helper.log (launchd's own capture of the process
// goes to a separate file). Windows rotates <dataDir>/helper-stderr.log only
// when WIREGUIDE_HELPER_STDERR=1. Linux keeps stderr (pkexec discards it).
func helperLogFile(goos, dataDir string, windowsOptIn bool) string {
	switch goos {
	case "darwin":
		return logrotate.HelperLogPath
	case "windows":
		if windowsOptIn && dataDir != "" {
			return filepath.Join(dataDir, logrotate.WindowsLogName)
		}
	}
	return ""
}

// openHelperLog opens the rotating helper log, or returns nil when this
// platform has none or it cannot be opened (the caller falls back to stderr).
func openHelperLog(dataDir string) io.Writer {
	path := helperLogFile(runtime.GOOS, dataDir, os.Getenv("WIREGUIDE_HELPER_STDERR") == "1")
	if path == "" {
		return nil
	}
	switch runtime.GOOS {
	case "windows":
		_ = os.MkdirAll(filepath.Dir(path), 0o755)
	case "darwin":
		// launchd creates its stderr capture 0644 and the plist keeps the
		// default umask; it can hold panic stacks, so match the helper log.
		logrotate.Restrict(logrotate.HelperStderrPath)
	}
	w, err := logrotate.Open(path, logrotate.HelperLogMaxBytes, logrotate.HelperLogMaxFiles)
	if err != nil {
		return nil
	}
	return w
}

// broadcastHandler is an slog.Handler that chains to a stderr handler AND
// broadcasts every log record to any IPC subscriber. This lets the GUI's
// LogViewer see what the helper is doing in real time — previously all
// helper logs went to stderr which is captured-and-discarded when the
// helper is spawned via osascript, so the viewer was effectively blank.
//
// Level is controlled by a shared slog.LevelVar that Helper.SetLogLevel
// mutates at runtime. Both the stderr path and the broadcast path honour
// the same level, so "change to DEBUG" in Settings immediately shows
// debug records in the viewer.
type broadcastHandler struct {
	levelVar *slog.LevelVar
	stderr   slog.Handler

	// broadcast is the helper's broadcaster — we look it up lazily via
	// getBroadcaster because the handler is installed in slog.SetDefault
	// BEFORE the Helper struct is fully constructed.
	getBroadcaster func() func(method string, params interface{})

	// groups is the WithGroup prefix ("g1.g2.") for attrs added after it;
	// attrs is the pre-rendered WithAttrs text (" g1.k=v ..."). The
	// viewer line is flat, so a group shows as dotted key prefixes, the
	// same way the text handler writes the helper log.
	groups string
	attrs  string
}

func newBroadcastHandler(levelVar *slog.LevelVar, getBroadcaster func() func(string, interface{}), dataDir string) *broadcastHandler {
	out := openHelperLog(dataDir)
	if out == nil {
		out = os.Stderr
	}
	return newBroadcastHandlerTo(levelVar, getBroadcaster, out)
}

func newBroadcastHandlerTo(levelVar *slog.LevelVar, getBroadcaster func() func(string, interface{}), out io.Writer) *broadcastHandler {
	stderr := slog.NewTextHandler(out, &slog.HandlerOptions{
		Level:     levelVar,
		AddSource: true,
	})
	return &broadcastHandler{
		levelVar:       levelVar,
		stderr:         stderr,
		getBroadcaster: getBroadcaster,
	}
}

func (h *broadcastHandler) Enabled(_ context.Context, l slog.Level) bool {
	return l >= h.levelVar.Level()
}

func (h *broadcastHandler) Handle(ctx context.Context, r slog.Record) error {
	// Always write to the helper log (rotating file on macOS, stderr
	// elsewhere).
	_ = h.stderr.Handle(ctx, r)

	// Render the same record as a single flat string for the viewer:
	// WithAttrs-captured attrs first, then record-local attrs.
	var b strings.Builder
	b.WriteString(r.Message)
	b.WriteString(h.attrs)
	r.Attrs(func(a slog.Attr) bool {
		appendAttr(&b, h.groups, a)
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
		Source:  "helper",
		Message: b.String(),
	}
	if !r.Time.IsZero() {
		entry.Time = r.Time.UTC().Format(time.RFC3339Nano)
	}

	if bc := h.getBroadcaster(); bc != nil {
		bc(ipc.EventLog, entry)
	}
	return nil
}

// appendAttr writes a as " prefix+key=value", flattening groups into
// dotted keys. Following the slog.Handler rules, values are resolved, an
// attr whose key and value are both zero is dropped, a group with no
// attrs is dropped, and a group with an empty key is inlined.
func appendAttr(b *strings.Builder, prefix string, a slog.Attr) {
	a.Value = a.Value.Resolve()
	if a.Equal(slog.Attr{}) {
		return
	}
	if a.Value.Kind() == slog.KindGroup {
		if a.Key != "" {
			prefix += a.Key + "."
		}
		for _, ga := range a.Value.Group() {
			appendAttr(b, prefix, ga)
		}
		return
	}
	fmt.Fprintf(b, " %s%s=%v", prefix, a.Key, a.Value.Any())
}

func (h *broadcastHandler) clone() *broadcastHandler {
	c := *h
	return &c
}

func (h *broadcastHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	if len(attrs) == 0 {
		return h
	}
	c := h.clone()
	c.stderr = h.stderr.WithAttrs(attrs)
	var b strings.Builder
	b.WriteString(h.attrs)
	for _, a := range attrs {
		appendAttr(&b, h.groups, a)
	}
	c.attrs = b.String()
	return c
}

func (h *broadcastHandler) WithGroup(name string) slog.Handler {
	if name == "" {
		return h
	}
	c := h.clone()
	c.stderr = h.stderr.WithGroup(name)
	c.groups = h.groups + name + "."
	return c
}

// parseLevel maps a user-facing string ("debug", "info", ...) to slog.Level.
// Unknown strings default to Info.
func parseLevel(s string) slog.Level {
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
