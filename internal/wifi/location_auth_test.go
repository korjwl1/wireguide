package wifi

import "testing"

func TestMapLocationAuthStatus(t *testing.T) {
	cases := map[int]string{
		0: LocationNotDetermined, 1: LocationRestricted, 2: LocationDenied,
		3: LocationAuthorized, 4: LocationAuthorized, -2: LocationDisabled,
		-1: LocationUnknown, 99: LocationUnknown,
	}
	for raw, want := range cases {
		if got := mapLocationAuthStatus(raw); got != want {
			t.Errorf("raw %d: got %q want %q", raw, got, want)
		}
	}
}

func TestLocationAuthorizationUsesStub(t *testing.T) {
	old := locationAuthRawFn
	defer func() { locationAuthRawFn = old }()
	locationAuthRawFn = func() int { return 2 }
	if got := LocationAuthorization(); got != LocationDenied {
		t.Fatalf("got %q", got)
	}
	locationAuthRawFn = func() int { return -2 }
	if got := LocationAuthorization(); got != LocationDisabled {
		t.Fatalf("got %q", got)
	}
}

// resetLocationGrant puts the grant tracker back to its launch state.
func resetLocationGrant(t *testing.T) {
	t.Helper()
	locationAuthMu.Lock()
	locationAuthLast = locationRawUnreported
	locationAuthMu.Unlock()
	select {
	case <-locationGranted:
	default:
	}
}

func granted() bool {
	select {
	case <-LocationAuthorizationGranted():
		return true
	default:
		return false
	}
}

func TestLocationGrantSignalsOnlyOnChangeToAuthorized(t *testing.T) {
	resetLocationGrant(t)
	defer resetLocationGrant(t)

	noteLocationAuthStatus(3)
	if granted() {
		t.Fatal("the first report after launch must not signal")
	}
	noteLocationAuthStatus(4)
	if granted() {
		t.Fatal("authorized -> authorized must not signal")
	}
	for _, from := range []int{0, 1, 2, locationRawDisabled} {
		noteLocationAuthStatus(from)
		if granted() {
			t.Fatalf("change to %d must not signal", from)
		}
		noteLocationAuthStatus(3)
		if !granted() {
			t.Fatalf("%d -> authorized must signal", from)
		}
	}
}

func TestLocationGrantNeverBlocksAndCoalesces(t *testing.T) {
	resetLocationGrant(t)
	defer resetLocationGrant(t)

	noteLocationAuthStatus(2)
	for i := 0; i < 3; i++ { // nobody receiving yet
		noteLocationAuthStatus(3)
		noteLocationAuthStatus(2)
	}
	if !granted() {
		t.Fatal("a grant with no receiver must stay buffered")
	}
	if granted() {
		t.Fatal("pending grants must coalesce into one signal")
	}
}
