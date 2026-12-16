package reconnect

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

type chanNetworkDetector struct{ ch chan struct{} }

func (d *chanNetworkDetector) Start()                      {}
func (d *chanNetworkDetector) Stop()                       {}
func (d *chanNetworkDetector) ChangeChan() <-chan struct{} { return d.ch }

// The network-change hook runs on every detector signal, also when nothing
// is connected and no reconnect follows.
func TestNetworkChangeFnRunsWithoutReconnect(t *testing.T) {
	var reconnects atomic.Int32
	mon, _, _ := newTestMonitor(testConfig(), func(context.Context, string) error {
		reconnects.Add(1)
		return nil
	})
	detector := &chanNetworkDetector{ch: make(chan struct{}, 1)}
	mon.networkDetector = detector
	var changes atomic.Int32
	mon.SetNetworkChangeFn(func() { changes.Add(1) })
	mon.Start()
	t.Cleanup(mon.Stop)
	detector.ch <- struct{}{}
	waitFor(t, time.Second, "network change hook", func() bool { return changes.Load() == 1 })
	if reconnects.Load() != 0 {
		t.Fatal("network change reconnected with nothing connected")
	}
}
