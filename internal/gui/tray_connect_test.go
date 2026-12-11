package gui

import (
	"errors"
	"testing"

	"github.com/korjwl1/wireguide/internal/diag"
)

// TestTrayConnectHandsConflictsToWindow: the tray used to call Connect
// without the conflict check the window runs, so a shared Address or
// overlapping routes went unnoticed from the tray.
func TestTrayConnectHandsConflictsToWindow(t *testing.T) {
	for _, tc := range []struct {
		name        string
		conflicts   []diag.ConflictInfo
		checkErr    error
		wantConnect bool
	}{
		{"no conflicts", nil, nil, true},
		{"address conflict", []diag.ConflictInfo{{InterfaceName: "home", Owner: diag.OwnerAddress}}, nil, false},
		{"route conflict", []diag.ConflictInfo{{InterfaceName: "utun4", Owner: "Tailscale"}}, nil, false},
		{"check failed", nil, errors.New("load failed"), true},
	} {
		var connected, handed string
		err := trayConnect("office",
			func(string) ([]diag.ConflictInfo, error) { return tc.conflicts, tc.checkErr },
			func(n string) error { connected = n; return nil },
			func(n string) { handed = n })
		if err != nil {
			t.Fatalf("%s: err = %v", tc.name, err)
		}
		if got := connected == "office"; got != tc.wantConnect {
			t.Errorf("%s: connected = %q", tc.name, connected)
		}
		if got := handed == "office"; got == tc.wantConnect {
			t.Errorf("%s: handed to window = %q", tc.name, handed)
		}
	}
}
