//go:build !darwin

package tunnel

import "golang.zx2c4.com/wireguard/tun"

// wrapPlatformTUN returns dev unchanged; the utun tuning is macOS-only.
func wrapPlatformTUN(dev tun.Device, _ string) tun.Device {
	return dev
}
