//go:build !windows

package app

import "os"

func isCloudPath(string) bool   { return false }
func isCloudFile(*os.File) bool { return false }
