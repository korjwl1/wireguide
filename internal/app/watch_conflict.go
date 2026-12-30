package app

import (
	"path/filepath"
	"regexp"
	"strings"
)

// Sync clients keep both sides of a conflict by writing a second file next
// to the original. Importing it would add a near-duplicate tunnel, so such
// copies are skipped and listed in the watch-folder status instead.
var (
	// Dropbox: "work (conflicted copy)", "work (Alice's conflicted copy
	// 2024-05-01)". Nextcloud and ownCloud: "work (conflicted copy
	// 2024-05-01 101112)".
	conflictedCopyPattern = regexp.MustCompile(`(?i)\([^()]*conflicted copy[^()]*\)`)
	// iCloud Drive numbers the second copy "work 2" (then 3, 4, …); Google
	// Drive and Windows Explorer use "work (1)". Such names are also normal
	// tunnel names ("office 2"), so they count only when the unnumbered
	// original sits in the same folder.
	numberedCopyPattern = regexp.MustCompile(`^(.+?)(?: [2-9]| [1-9][0-9]| \([1-9][0-9]?\))$`)
)

// isSyncConflictCopy reports whether base (a file name without ".conf") is a
// sync client's conflict copy. hasOriginal reports whether "<name>.conf"
// exists in the same folder.
//
// Not detected: OneDrive's "work-HOSTNAME" copies, which cannot be told
// apart from a normal hyphenated name ("work-home").
func isSyncConflictCopy(base string, hasOriginal func(name string) bool) bool {
	if conflictedCopyPattern.MatchString(base) {
		return true
	}
	// Syncthing: "work.sync-conflict-20240501-101112-ABCDEFG".
	if strings.Contains(strings.ToLower(base), ".sync-conflict-") {
		return true
	}
	m := numberedCopyPattern.FindStringSubmatch(base)
	return m != nil && hasOriginal(m[1])
}

// numberedSibling reports whether file name is a numbered copy of original.
func numberedSibling(name, original string) bool {
	m := numberedCopyPattern.FindStringSubmatch(strings.TrimSuffix(name, filepath.Ext(name)))
	return m != nil && m[1] == strings.TrimSuffix(original, filepath.Ext(original))
}
