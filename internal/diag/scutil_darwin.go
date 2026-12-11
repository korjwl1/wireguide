//go:build darwin

package diag

import (
	"context"
	"fmt"
	"os/exec"
)

// readScutilDNS runs `scutil --dns` (bounded by ctx) and parses its resolver
// blocks. It is the only place the diagnostics read the macOS resolver
// configuration.
func readScutilDNS(ctx context.Context) ([]scutilResolver, error) {
	cmd := exec.CommandContext(ctx, "scutil", "--dns")
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("scutil --dns: %w", err)
	}
	return parseScutilDNS(string(out)), nil
}
