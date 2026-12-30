package app

import (
	"io/fs"
	"testing"
)

// The tags come from winnt.h. OneDrive uses the numbered variants.
func TestCloudReparseTags(t *testing.T) {
	for tag, want := range map[uint32]bool{
		0x9000001A: true, 0x9000101A: true, 0x9000601A: true, 0x9000F01A: true,
		0xA000000C: false, // symlink
		0xA0000003: false, // mount point
		0x80000013: false, // deduplicated, already regular in Go
		0x80000023: false, // AF_UNIX
		0x8000001B: false, // app execution alias
		0:          false,
	} {
		if isCloudReparseTag(tag) != want {
			t.Errorf("tag %#x: want %v", tag, want)
		}
	}
}

func TestImportableMode(t *testing.T) {
	yes, no := func() bool { return true }, func() bool { return false }
	if !importableMode(0600, no) || !importableMode(fs.ModeIrregular|0666, yes) {
		t.Fatal("ordinary or cloud file refused")
	}
	for _, mode := range []fs.FileMode{
		fs.ModeSymlink, fs.ModeDir, fs.ModeDir | fs.ModeIrregular, fs.ModeSymlink | fs.ModeIrregular,
		fs.ModeNamedPipe, fs.ModeSocket, fs.ModeDevice,
	} {
		if importableMode(mode, yes) {
			t.Errorf("accepted %v", mode)
		}
	}
	if importableMode(fs.ModeIrregular, no) {
		t.Error("accepted an unknown reparse point")
	}
}
