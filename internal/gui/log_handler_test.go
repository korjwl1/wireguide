package gui

import (
	"context"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"testing/slogtest"
	"time"

	"github.com/korjwl1/wireguide/internal/ipc"
)

func newTestGUILogHandler() *guiLogHandler {
	return newGUILogHandler(new(slog.LevelVar), slog.NewTextHandler(io.Discard, nil))
}

// pendingEntries returns the entries buffered before the app is bound.
func pendingEntries(h *guiLogHandler) []ipc.LogEntry {
	h.state.mu.Lock()
	defer h.state.mu.Unlock()
	return append([]ipc.LogEntry(nil), h.state.pending...)
}

// viewerFields parses a viewer line ("msg k=v g.k=v source=f:1") back into
// nested maps, the shape slogtest expects.
func viewerFields(e ipc.LogEntry) map[string]any {
	m := map[string]any{slog.LevelKey: e.Level}
	if e.Time != "" {
		m[slog.TimeKey] = e.Time
	}
	tokens := strings.Split(e.Message, " ")
	m[slog.MessageKey] = tokens[0]
	for _, tok := range tokens[1:] {
		key, val, ok := strings.Cut(tok, "=")
		if !ok || key == "source" {
			continue
		}
		parts := strings.Split(key, ".")
		cur := m
		for _, g := range parts[:len(parts)-1] {
			sub, ok := cur[g].(map[string]any)
			if !ok {
				sub = map[string]any{}
				cur[g] = sub
			}
			cur = sub
		}
		cur[parts[len(parts)-1]] = val
	}
	return m
}

func TestGUILogHandlerSlogContract(t *testing.T) {
	var h *guiLogHandler
	slogtest.Run(t, func(*testing.T) slog.Handler {
		h = newTestGUILogHandler()
		return h
	}, func(t *testing.T) map[string]any {
		got := pendingEntries(h)
		if len(got) != 1 {
			t.Fatalf("buffered %d entries, want 1", len(got))
		}
		return viewerFields(got[0])
	})
}

// Ungrouped records must render exactly as before groups were supported.
func TestGUILogHandlerUngroupedLineUnchanged(t *testing.T) {
	h := newTestGUILogHandler()
	when := time.Date(2026, 12, 11, 5, 6, 7, 8, time.UTC)
	r := slog.NewRecord(when, slog.LevelWarn, "helper restarted", 0)
	r.AddAttrs(slog.String("reason", "socket closed"), slog.Int("attempt", 2), slog.Duration("after", time.Second))
	if err := h.WithAttrs([]slog.Attr{slog.Bool("darwin", true)}).Handle(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	want := ipc.LogEntry{
		Time:    "2026-12-11T05:06:07.000000008Z",
		Level:   "warn",
		Source:  "gui",
		Message: "helper restarted darwin=true reason=socket closed attempt=2 after=1s",
	}
	if got := pendingEntries(h); len(got) != 1 || got[0] != want {
		t.Fatalf("entries = %+v, want [%+v]", got, want)
	}
}

func TestGUILogHandlerKeepsGroups(t *testing.T) {
	h := newTestGUILogHandler()
	l := slog.New(h)
	l.With("a", 1).WithGroup("peer").With("id", "p1").Info("msg", "rx", 2, slog.Group("err", "code", 3))
	got := pendingEntries(h)
	want := "msg a=1 peer.id=p1 peer.rx=2 peer.err.code=3 source="
	if len(got) != 1 || !strings.HasPrefix(got[0].Message, want) {
		t.Fatalf("entries = %+v, want one line with prefix %q", got, want)
	}
}

// Loggers derived before the app is bound share the root's buffer and, after
// the bind, its emitter.
func TestGUILogHandlerDerivedLoggersShareState(t *testing.T) {
	h := newTestGUILogHandler()
	derived := slog.New(h).With("component", "monitor").WithGroup("g")
	derived.Info("before bind")

	var mu sync.Mutex
	var emitted []string
	h.state.bind(func(e ipc.LogEntry) {
		mu.Lock()
		emitted = append(emitted, e.Message)
		mu.Unlock()
	})
	derived.Info("after bind")

	mu.Lock()
	defer mu.Unlock()
	if len(emitted) != 2 || !strings.HasPrefix(emitted[0], "before bind component=monitor") || !strings.HasPrefix(emitted[1], "after bind component=monitor") {
		t.Fatalf("emitted = %q, want the pre-bind line replayed then the post-bind line", emitted)
	}
	if got := pendingEntries(h); len(got) != 0 {
		t.Fatalf("pending after bind = %+v, want empty", got)
	}
}
