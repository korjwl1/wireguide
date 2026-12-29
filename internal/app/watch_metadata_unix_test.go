//go:build !windows

package app

import (
	"crypto/sha256"
	"fmt"
	"sync"
	"testing"

	"github.com/korjwl1/wireguide/internal/storage"
)

// Each writer can use a separate TunnelStore for the same sidecar.
func TestWatchFolderKeepsConcurrentHealthDDNSAndNotes(t *testing.T) {
	f := newWatchFixture(t)
	f.start()
	f.write("lab.conf", watchConf("192.0.2.5"))
	f.flush()
	other := &TunnelService{tunnelStore: storage.NewTunnelStore(f.svc.tunnelStore.Dir())}
	for i, value := range []string{"on", "off", "inherit"} {
		var wg sync.WaitGroup
		start := make(chan struct{})
		wg.Add(3)
		go func() {
			defer wg.Done()
			<-start
			if err := other.SetTunnelHealthCheck("lab", value); err != nil {
				t.Error(err)
			}
		}()
		go func() {
			defer wg.Done()
			<-start
			if err := other.SetTunnelNotes("lab", "kept-"+value); err != nil {
				t.Error(err)
			}
		}()
		go func() {
			defer wg.Done()
			<-start
			if err := other.SetTunnelDynamicDNS("lab", i%2 == 0); err != nil {
				t.Error(err)
			}
		}()
		dns := fmt.Sprintf("192.0.2.%d", i+6)
		content := watchConf(dns)
		f.write("lab.conf", content)
		close(start)
		f.flush()
		wg.Wait()
		// A concurrent sidecar edit can defer the commit to a fresh scan.
		if state := f.flush(); len(state.Files) != 0 {
			t.Fatalf("unexpected watch status: %+v", state.Files)
		}
		v, err := f.svc.GetTunnelHealthCheck("lab")
		if err != nil || v != value {
			t.Fatalf("expected %q; got %q: %v", value, v, err)
		}
		meta, err := f.svc.tunnelStore.LoadMeta("lab")
		if err != nil || meta.WatchFile == "" || meta.WatchSHA256 != fmt.Sprintf("%x", sha256.Sum256([]byte(content))) || meta.Notes != "kept-"+value || meta.DynamicDNS != (i%2 == 0) {
			t.Fatalf("watch metadata, DDNS or notes lost: %v", err)
		}
		if got := f.dns("lab"); got != dns {
			t.Fatalf("DNS = %q, want %q", got, dns)
		}
	}
}
