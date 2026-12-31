package app

import (
	"fmt"
	"strings"
	"time"

	"github.com/korjwl1/wireguide/internal/storage"
)

// UniqueTunnelName turns a file's base name into a valid tunnel name that no
// stored tunnel uses, adding "-1", "-2", … when it is taken.
func (s *TunnelService) UniqueTunnelName(raw string) (string, error) {
	names, err := s.tunnelStore.List()
	if err != nil {
		return "", err
	}
	base := storage.SanitizeTunnelName(raw)
	for i := range maxNumberedNames {
		candidate := numberedName(base, i)
		if storedName(names, candidate) == "" {
			return candidate, nil
		}
	}
	return numberedName(base, int(time.Now().UnixMilli())), nil
}

const maxNumberedNames = 1000

// numberedName is base for 0 and "base-n" after that, within the length limit.
func numberedName(base string, n int) string {
	if n == 0 {
		return base
	}
	suffix := fmt.Sprintf("-%d", n)
	return base[:min(len(base), 64-len(suffix))] + suffix
}

// storedName returns the entry of names equal to name ignoring case (one
// file on APFS and NTFS), or "".
func storedName(names []string, name string) string {
	for _, existing := range names {
		if strings.EqualFold(existing, name) {
			return existing
		}
	}
	return ""
}
