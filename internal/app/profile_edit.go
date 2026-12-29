package app

import (
	"errors"
	"fmt"

	"github.com/korjwl1/wireguide/internal/domain"
	"github.com/korjwl1/wireguide/internal/ipc"
	"github.com/korjwl1/wireguide/internal/storage"
)

var errProfileInUse = errors.New("tunnel is connected or waiting to reconnect")

// commitEdit keeps the potentially slow file preparation in the GUI. Only the
// helper can decide atomically whether the profile is safe to replace.
func (s *TunnelService) commitEdit(cfg *domain.WireGuardConfig, file, sum string) error {
	// A notes or health edit can win between staging and publication.
	// Rebuild the watched sidecar from current metadata, with a bounded
	// retry budget even under a continuous stream of concurrent edits.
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
			return fmt.Errorf("restart WireGuide with the updated helper to edit profiles")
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
