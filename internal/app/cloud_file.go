package app

import "io/fs"

// importableMode reports whether a file holds ordinary content. Windows
// keeps files of a sync client (OneDrive, iCloud, Dropbox) as reparse
// points, which Go reports as irregular. Reading one works like reading any
// file and downloads it first if needed, so cloud says whether an irregular
// file is one of those. Links, devices and directories stay excluded.
func importableMode(mode fs.FileMode, cloud func() bool) bool {
	return mode.IsRegular() || mode.Type() == fs.ModeIrregular && cloud()
}

// isCloudReparseTag matches IO_REPARSE_TAG_CLOUD and its variants _1 to _F,
// which the Windows Cloud Files API uses for every sync provider.
func isCloudReparseTag(tag uint32) bool { return tag&^uint32(0xF000) == 0x9000001A }
