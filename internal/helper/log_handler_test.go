package helper

import (
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/slogtest"

	"github.com/korjwl1/wireguide/internal/ipc"

	"github.com/korjwl1/wireguide/internal/logrotate"
)

func TestHelperLogFile(t *testing.T) {
	dir := "/data"
	cases := []struct {
		goos string
		opt  bool
		want string
	}{
		{"darwin", false, logrotate.HelperLogPath},
		{"darwin", true, logrotate.HelperLogPath},
		{"windows", false, ""},
		{"windows", true, filepath.Join(dir, logrotate.WindowsLogName)},
		{"linux", false, ""},
		{"linux", true, ""},
	}
	for _, c := range cases {
		if got := helperLogFile(c.goos, dir, c.opt); got != c.want {
			t.Errorf("helperLogFile(%s, opt=%v) = %q, want %q", c.goos, c.opt, got, c.want)
		}
	}
}

// Handler output must go through the rotating writer so the live file is
// rotated at the size threshold.
func TestBroadcastHandlerWritesThroughRotatingLog(t *testing.T) {
	path := filepath.Join(t.TempDir(), "helper.log")
	w, err := logrotate.Open(path, 2048, 2)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	l := slog.New(newBroadcastHandlerTo(new(slog.LevelVar), func() func(string, interface{}) { return nil }, w))
	for i := 0; i < 100; i++ {
		l.Info("a line long enough to fill the rotation budget quickly", "i", i)
	}
	if _, err := os.Stat(path + ".1"); err != nil {
		t.Errorf("expected a rotated sibling: %v", err)
	}
	if fi, err := os.Stat(path); err != nil || fi.Size() > 2048 {
		t.Errorf("live log missing or over the cap: %v", err)
	}
}

// broadcastCapture records the LogEntry values a broadcastHandler sends.
type broadcastCapture struct {
	mu      sync.Mutex
	entries []ipc.LogEntry
}

func (c *broadcastCapture) get() func(string, interface{}) {
	return func(_ string, params interface{}) {
		c.mu.Lock()
		c.entries = append(c.entries, params.(ipc.LogEntry))
		c.mu.Unlock()
	}
}

func newCapturedBroadcastHandler(c *broadcastCapture) *broadcastHandler {
	return newBroadcastHandlerTo(new(slog.LevelVar), c.get, discardWriter{})
}

type discardWriter struct{}

func (discardWriter) Write(p []byte) (int, error) { return len(p), nil }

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

func TestBroadcastHandlerSlogContract(t *testing.T) {
	var c *broadcastCapture
	slogtest.Run(t, func(*testing.T) slog.Handler {
		c = &broadcastCapture{}
		return newCapturedBroadcastHandler(c)
	}, func(t *testing.T) map[string]any {
		c.mu.Lock()
		defer c.mu.Unlock()
		if len(c.entries) != 1 {
			t.Fatalf("broadcast %d entries, want 1", len(c.entries))
		}
		return viewerFields(c.entries[0])
	})
}

func TestBroadcastHandlerKeepsGroups(t *testing.T) {
	c := &broadcastCapture{}
	l := slog.New(newCapturedBroadcastHandler(c))
	l.With("a", 1).WithGroup("peer").With("id", "p1").Info("msg", "rx", 2, slog.Group("err", "code", 3))
	got := c.entries[0].Message
	want := "msg a=1 peer.id=p1 peer.rx=2 peer.err.code=3 source="
	if !strings.HasPrefix(got, want) {
		t.Fatalf("viewer line = %q, want prefix %q", got, want)
	}
}
