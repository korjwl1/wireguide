package domain

// ProfileEdit identifies user-owned snapshots in the tunnel store. WatchFile
// is compared with the current sidecar as an opaque string and never opened.
type ProfileEdit struct {
	Name        string `json:"name"`
	ID          string `json:"id"`
	Previous    string `json:"previous"`
	WatchFile   string `json:"watch_file,omitempty"`
	WatchSHA256 string `json:"watch_sha256,omitempty"`
}
