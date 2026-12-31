package app

import (
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
)

// isCloudPath looks at the directory entry, which never downloads the file.
func isCloudPath(path string) bool {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return false
	}
	var data windows.Win32finddata
	handle, err := windows.FindFirstFile(name, &data)
	if err != nil {
		return false
	}
	_ = windows.FindClose(handle)
	// Reserved0 holds the reparse tag only for a reparse point.
	return data.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 && isCloudReparseTag(data.Reserved0)
}

func isCloudFile(f *os.File) bool {
	// FILE_ATTRIBUTE_TAG_INFO
	var info struct{ FileAttributes, ReparseTag uint32 }
	err := windows.GetFileInformationByHandleEx(windows.Handle(f.Fd()), windows.FileAttributeTagInfo,
		(*byte)(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info)))
	return err == nil && info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 && isCloudReparseTag(info.ReparseTag)
}
