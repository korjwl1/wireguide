package app

import (
	"errors"
	"fmt"

	"github.com/korjwl1/wireguide/internal/domain"
	"github.com/korjwl1/wireguide/internal/ipc"
	"github.com/korjwl1/wireguide/internal/storage"
)

var errProfileInUse = errors.New("tunnel is connected or waiting to reconnect")

// inUse asks the helper whether name is connected or waiting to reconnect.
func (s *TunnelService) inUse(name string) (bool, error) {
	var active ipc.ActiveTunnelsResponse
	err := s.call(ipc.MethodActiveTunnels, ipc.ActiveTunnelsRequest{AwaitIdle: name}, &active)
	return active.InUse(name), err
}

// commitEdit keeps the potentially slow file preparation in the GUI. Only the
// helper can decide atomically whether the profile is safe to replace.
func (s *TunnelService) commitEdit(cfg *domain.WireGuardConfig, file, sum string) error {
	// A notes or health edit can win between staging and publication. Stage
	// again from the current metadata, at most three times in all.
	for attempt := 0; ; attempt++ {
		err := s.commitEditOnce(cfg, file, sum)
		if file == "" || !errors.Is(err, storage.ErrEditChanged) || attempt >= 2 {
			return err
		}
	}
}

func (s *TunnelService) commitEditOnce(cfg *domain.WireGuardConfig, file, sum string) error {
	edit, cleanup, err := s.tunnelStore.StageEdit(cfg, file, sum)
	if err != nil {
		return err
	}
	defer cleanup()
	var result ipc.CommitEditResponse
	if err := s.call(ipc.MethodCommitEdit, edit, &result); err != nil {
		if isMethodNotFound(err) {
			return fmt.Errorf("the running helper is too old to save edits; quit WireGuide and open it again")
		}
		return err
	}
	switch {
	case result.Busy:
		return errProfileInUse
	case result.Changed:
		return storage.ErrEditChanged
	case result.Applied:
		return nil
	default:
		return fmt.Errorf("helper did not confirm the profile update")
	}
}
