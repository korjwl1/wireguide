//go:build windows

package helper

import (
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// deriveUserAppSupport returns the %APPDATA%\wireguide directory of the user
// who started the GUI.
//
// The helper is an elevated process, not a service. When the user approves
// the UAC prompt as themselves it runs under the same account, and its own
// APPDATA is the right one (and honours a redirected folder). A standard
// user instead enters another account's administrator password: the helper
// then runs as that administrator and its environment describes the wrong
// profile, so the folder is looked up from sid, the SID the GUI passed.
func deriveUserAppSupport(_ int, sid string) (string, error) {
	if sid != "" && !isCurrentUser(sid) {
		home, err := profileDirectory(sid)
		if err != nil {
			return "", err
		}
		return filepath.Join(home, "AppData", "Roaming", "wireguide"), nil
	}
	if appdata := os.Getenv("APPDATA"); appdata != "" {
		return filepath.Join(appdata, "wireguide"), nil
	}
	if local := os.Getenv("LOCALAPPDATA"); local != "" {
		return filepath.Join(local, "wireguide"), nil
	}
	if pd := os.Getenv("PROGRAMDATA"); pd != "" {
		return filepath.Join(pd, "wireguide"), nil
	}
	return "", fmt.Errorf("no APPDATA/LOCALAPPDATA/PROGRAMDATA env available")
}

func isCurrentUser(sid string) bool {
	want, err := windows.StringToSid(sid)
	if err != nil {
		return false
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	return err == nil && windows.EqualSid(user.User.Sid, want)
}

// profileDirectory reads the profile folder Windows recorded for sid. The
// key is writable by administrators only, unlike the user's own shell-folder
// settings, so a user cannot point the helper at a folder of their choice.
func profileDirectory(sid string) (string, error) {
	parsed, err := windows.StringToSid(sid)
	if err != nil {
		return "", err
	}
	key, err := registry.OpenKey(registry.LOCAL_MACHINE,
		`SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\`+parsed.String(), registry.QUERY_VALUE)
	if err != nil {
		return "", fmt.Errorf("no Windows profile for the session user: %w", err)
	}
	defer key.Close()
	dir, _, err := key.GetStringValue("ProfileImagePath")
	if err != nil {
		return "", err
	}
	if expanded, err := registry.ExpandString(dir); err == nil {
		dir = expanded
	}
	if !filepath.IsAbs(dir) {
		return "", fmt.Errorf("profile folder of the session user is not an absolute path")
	}
	return dir, nil
}
