package ipc

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestCloseLogLevel guards #95: the GUI health monitor probes the helper
// every 5 seconds with a transient client, so its close must not log at
// Info. Closing a long-lived client stays at Info.
func TestCloseLogLevel(t *testing.T) {
	addr, _, _, _ := startTransientTestServer(t)

	// The server goroutines log through the same default logger.
	var buf lockedBuffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(prev) })

	closeLine := func() string {
		for _, line := range strings.Split(buf.string(), "\n") {
			if strings.Contains(line, "ipc client: Close() called") {
				return line
			}
		}
		return ""
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, err := ProbeHelper(ctx, addr); err != nil {
		t.Fatalf("ProbeHelper: %v", err)
	}
	if line := closeLine(); !strings.Contains(line, "level=DEBUG") {
		t.Errorf("transient close logged %q, want level=DEBUG", line)
	}

	buf.reset()
	client, err := NewClient(addr)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	client.Close()
	if line := closeLine(); !strings.Contains(line, "level=INFO") {
		t.Errorf("control client close logged %q, want level=INFO", line)
	}
}

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) string() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func (b *lockedBuffer) reset() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.buf.Reset()
}
