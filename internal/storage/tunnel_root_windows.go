package storage

import (
	"fmt"
	"os"

	"golang.org/x/sys/windows"
)

func verifyProfileDirectory(info os.FileInfo, _ int, _ bool) error {
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("profile directory is a reparse point")
	}
	return nil
}

func verifyProfileFile(info os.FileInfo, _ int) error {
	if !info.Mode().IsRegular() {
		return fmt.Errorf("profile is not a regular file")
	}
	return nil
}

func verifyProfileRoot(root *os.Root, uid int, sid string) error {
	f, err := root.Open(".")
	if err != nil {
		return err
	}
	defer f.Close()
	return verifyProfileHandle(f, uid, sid)
}
func verifyProfileHandle(f *os.File, uid int, sid string) error {
	if sid == "" {
		return fmt.Errorf("authenticated profile owner SID is required")
	}
	expected, err := windows.StringToSid(sid)
	if err != nil {
		return err
	}
	sd, err := windows.GetSecurityInfo(windows.Handle(f.Fd()), windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return err
	}
	var self *windows.SID
	if user, err := windows.GetCurrentProcessToken().GetTokenUser(); err == nil {
		self = user.User.Sid
	}
	if !profileOwnerAllowed(owner, expected, self) {
		return fmt.Errorf("profile belongs to another Windows user")
	}
	return nil
}

// profileOwnerAllowed accepts the session user as owner. Windows makes the
// Administrators group the owner of what an elevated process creates (UAC
// off, or "Run as administrator"), so that group is accepted too, but only
// when this process runs as the session user: then the user is an
// administrator and no one with fewer rights can have created the file. A
// helper started with another account's password (self differs) serves a
// standard user, whose files are never owned by the group.
func profileOwnerAllowed(owner, expected, self *windows.SID) bool {
	if owner == nil || expected == nil {
		return false
	}
	if windows.EqualSid(owner, expected) {
		return true
	}
	return self != nil && windows.EqualSid(self, expected) && owner.IsWellKnown(windows.WinBuiltinAdministratorsSid)
}
func openProfileRead(root *os.Root, name string) (*os.File, error) { return root.Open(name) }
