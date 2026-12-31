//go:build windows

package storage

import (
	"testing"

	"golang.org/x/sys/windows"
)

func TestProfileOwnerAllowed(t *testing.T) {
	sid := func(s string) *windows.SID {
		parsed, err := windows.StringToSid(s)
		if err != nil {
			t.Fatal(err)
		}
		return parsed
	}
	user, other := sid("S-1-5-21-1-2-3-1001"), sid("S-1-5-21-1-2-3-1002")
	admins, system := sid("S-1-5-32-544"), sid("S-1-5-18")
	for _, c := range []struct {
		name                  string
		owner, expected, self *windows.SID
		want                  bool
	}{
		{"own file", user, user, user, true},
		{"own file, helper under another account", user, user, other, true},
		{"created elevated by the same user", admins, user, user, true},
		{"administrators' file offered to a standard user", admins, user, other, false},
		{"another user's file", other, user, user, false},
		{"system file", system, user, user, false},
		{"helper account unknown", admins, user, nil, false},
		{"no owner", nil, user, user, false},
	} {
		if got := profileOwnerAllowed(c.owner, c.expected, c.self); got != c.want {
			t.Errorf("%s: got %v", c.name, got)
		}
	}
}

// A file this process creates is owned by its user, or by the Administrators
// group when the process is elevated. Both must be readable as that user.
func TestPrivilegedStoreReadsFilesOfItsOwnUser(t *testing.T) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	cfg := testConfig()
	cfg.Name = "owned"
	if err := NewTunnelStore(dir).Save(cfg); err != nil {
		t.Fatal(err)
	}
	if _, err := NewUserTunnelStore(dir, -1, user.User.Sid.String()).Load("owned"); err != nil {
		t.Fatal(err)
	}
	if _, err := NewUserTunnelStore(dir, -1, "S-1-5-21-1-2-3-1002").Load("owned"); err == nil {
		t.Fatal("profile was read for another user")
	}
}
