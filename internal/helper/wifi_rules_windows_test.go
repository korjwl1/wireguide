//go:build windows

package helper

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func currentSID(t *testing.T) string {
	t.Helper()
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	return user.User.Sid.String()
}

func TestUserAppSupportOfSameUserFollowsEnvironment(t *testing.T) {
	t.Setenv("APPDATA", `C:\redirected\Roaming`)
	for _, sid := range []string{"", currentSID(t)} {
		got, err := deriveUserAppSupport(-1, sid)
		if err != nil || got != `C:\redirected\Roaming\wireguide` {
			t.Errorf("sid %q: %q, %v", sid, got, err)
		}
	}
}

// LocalSystem always has a profile and is never the account running tests
// in CI, so it stands in for "the helper runs as another account".
func TestUserAppSupportOfAnotherAccountComesFromItsProfile(t *testing.T) {
	const system = "S-1-5-18"
	if currentSID(t) == system {
		t.Skip("running as LocalSystem")
	}
	t.Setenv("APPDATA", `C:\helper-account\Roaming`)
	got, err := deriveUserAppSupport(-1, system)
	if err != nil {
		t.Fatal(err)
	}
	want := filepath.Join(os.Getenv("SystemRoot"), `system32\config\systemprofile\AppData\Roaming\wireguide`)
	if !strings.EqualFold(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestProfileDirectoryOfCurrentUser(t *testing.T) {
	got, err := profileDirectory(currentSID(t))
	if err != nil {
		t.Fatal(err)
	}
	if want := os.Getenv("USERPROFILE"); !strings.EqualFold(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestProfileDirectoryRejectsUnknownAccounts(t *testing.T) {
	for _, sid := range []string{"not-a-sid", "S-1-5-21-1-2-3-999999"} {
		if dir, err := profileDirectory(sid); err == nil {
			t.Errorf("%s: got %q", sid, dir)
		}
	}
}
