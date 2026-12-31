package healthcheck

import "fmt"

// Per-tunnel override of the global connection check. OverrideInherit follows
// the global setting and is stored as "".
const (
	OverrideInherit = "inherit"
	OverrideOn      = "on"
	OverrideOff     = "off"
)

// ParseOverride returns the stored form of an override chosen by the user.
func ParseOverride(value string) (string, error) {
	switch value {
	case OverrideOn, OverrideOff:
		return value, nil
	case OverrideInherit, "":
		return "", nil
	}
	return "", fmt.Errorf("invalid health check override %q", value)
}

// DisplayOverride names a stored override. An unknown value, for example from
// a newer version, reads as OverrideInherit, matching ResolveOverride.
func DisplayOverride(stored string) string {
	switch stored {
	case OverrideOn, OverrideOff:
		return stored
	}
	return OverrideInherit
}

// ResolveOverride reports whether the check applies to a tunnel: "on" and
// "off" win, anything else follows global.
func ResolveOverride(override string, global bool) bool {
	switch override {
	case OverrideOn:
		return true
	case OverrideOff:
		return false
	}
	return global
}
