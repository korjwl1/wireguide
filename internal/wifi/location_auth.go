package wifi

import "sync/atomic"

// Location Services authorization states reported to the GUI. Only the
// GUI process may call LocationAuthorization: the helper runs as root and
// must never request or report an authorization of its own.
const (
	LocationAuthorized    = "authorized"
	LocationDenied        = "denied"
	LocationRestricted    = "restricted"
	LocationNotDetermined = "not_determined"
	// LocationDisabled: Location Services is off for the whole Mac, so no
	// per-app setting can take effect.
	LocationDisabled = "disabled"
	LocationUnknown  = "unknown"
)

// Raw values: CLAuthorizationStatus (0-4) plus these two.
const (
	locationRawUnreported = -1
	locationRawDisabled   = -2
)

// mapLocationAuthStatus converts a raw status into one of the Location*
// strings. Unknown or unexpected values map to "unknown".
func mapLocationAuthStatus(raw int) string {
	switch raw {
	case 0:
		return LocationNotDetermined
	case 1:
		return LocationRestricted
	case 2:
		return LocationDenied
	case 3, 4:
		return LocationAuthorized
	case locationRawDisabled:
		return LocationDisabled
	default:
		return LocationUnknown
	}
}

// LocationAuthorization reports this process's Location Services status:
// authorized / denied / restricted / not_determined / disabled, or unknown
// before the first report and on non-macOS platforms. It reads the last
// reported value and makes no system call, so it is cheap to poll.
func LocationAuthorization() string {
	return mapLocationAuthStatus(int(locationAuthLast.Load()))
}

var (
	// locationAuthLast is the last raw status reported through
	// noteLocationAuthStatus, or locationRawUnreported before the first
	// report (always, in a process that never requests authorization).
	locationAuthLast = newLocationAuthLast()
	// locationGranted holds at most one pending grant signal. A grant that
	// arrives before anyone receives stays buffered until the first receive.
	locationGranted = make(chan struct{}, 1)
)

// LocationAuthorizationGranted returns a channel that receives a value when
// the Location Services state changes from a reported non-authorized state
// (not determined, restricted, denied or disabled) to authorized. The first
// report after launch never signals. Signals do not queue: several grants
// before a receive deliver one value. Intended for a single receiver.
func LocationAuthorizationGranted() <-chan struct{} {
	return locationGranted
}

// noteLocationAuthStatus records a reported raw status and signals
// LocationAuthorizationGranted on a non-authorized -> authorized change.
// It never blocks.
func noteLocationAuthStatus(raw int) {
	prev := int(locationAuthLast.Swap(int32(raw)))
	if prev == locationRawUnreported || !rawAuthorized(raw) || rawAuthorized(prev) {
		return
	}
	select {
	case locationGranted <- struct{}{}:
	default:
	}
}

func rawAuthorized(raw int) bool { return raw == 3 || raw == 4 }

func newLocationAuthLast() *atomic.Int32 {
	v := new(atomic.Int32)
	v.Store(locationRawUnreported)
	return v
}
