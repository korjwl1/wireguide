//go:build !windows

package app

import (
	"encoding/json"
	"errors"
	"reflect"
	"sync"
	"testing"

	"github.com/korjwl1/wireguide/internal/ipc"
)

// disconnectTunnelsService answers Disconnect with errs[name] (nil when
// absent) and records the requested names in order.
func disconnectTunnelsService(t *testing.T, errs map[string]error) (*TunnelService, func() []string) {
	var mu sync.Mutex
	var calls []string
	s := epochRPCServiceWithStatus(t, func() ConnectionStatus { return ConnectionStatus{} }, func(raw json.RawMessage) (interface{}, error) {
		var req ipc.DisconnectRequest
		if err := json.Unmarshal(raw, &req); err != nil {
			return nil, err
		}
		mu.Lock()
		calls = append(calls, req.TunnelName)
		mu.Unlock()
		if err := errs[req.TunnelName]; err != nil {
			return nil, err
		}
		return ipc.Empty{}, nil
	})
	return s, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), calls...)
	}
}

func TestDisconnectTunnelsAlreadyDisconnectedIsSuccess(t *testing.T) {
	s, calls := disconnectTunnelsService(t, map[string]error{
		"office-vpn": &ipc.CodedError{Code: ipc.ErrCodeNotConnected, Message: `tunnel "office-vpn" is not connected`},
	})
	if err := s.DisconnectTunnels([]string{"office-vpn", "home-vpn"}); err != nil {
		t.Fatalf("not-connected must count as success, got %v", err)
	}
	if got := calls(); !reflect.DeepEqual(got, []string{"office-vpn", "home-vpn"}) {
		t.Fatalf("calls = %v", got)
	}
}

func TestDisconnectTunnelsReturnsOtherErrors(t *testing.T) {
	s, calls := disconnectTunnelsService(t, map[string]error{
		"office-vpn": &ipc.CodedError{Code: ipc.ErrCodeInternalError, Message: "boom"},
	})
	err := s.DisconnectTunnels([]string{"office-vpn", "home-vpn"})
	var remote *ipc.Error
	if err == nil {
		t.Fatal("expected the disconnect error")
	}
	if !errors.As(err, &remote) || remote.Code != ipc.ErrCodeInternalError {
		t.Fatalf("unexpected error %v", err)
	}
	if got := calls(); !reflect.DeepEqual(got, []string{"office-vpn"}) {
		t.Fatalf("must stop at the first failure, calls = %v", got)
	}
}
