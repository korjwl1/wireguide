//go:build !windows

package diag

func scanTunnelAdapters() ([]ExistingInterface, error) { return nil, nil }
