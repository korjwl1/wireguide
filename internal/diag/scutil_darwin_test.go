//go:build darwin

package diag

import (
	"context"
	"os"
	"testing"
	"time"
)

// Opt-in live check: the other tests use scutil fixtures. This one runs the
// host's `scutil --dns` and only checks that it parses into resolvers.
func TestLiveScutilDNSParses(t *testing.T) {
	if os.Getenv("WIREGUIDE_TEST_MACOS_READONLY") != "1" {
		t.Skip("set WIREGUIDE_TEST_MACOS_READONLY=1 on macOS")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	blocks, err := readScutilDNS(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(blocks) == 0 {
		t.Fatal("scutil --dns listed no resolvers")
	}
}
