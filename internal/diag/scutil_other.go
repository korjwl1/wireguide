//go:build !darwin

package diag

import (
	"context"
	"errors"
)

// readScutilDNS is macOS only; elsewhere it always fails, so callers report
// the resolver configuration as unavailable.
func readScutilDNS(context.Context) ([]scutilResolver, error) {
	return nil, errors.New("scutil --dns is only available on macOS")
}
