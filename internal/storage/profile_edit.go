package storage

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/korjwl1/wireguide/internal/atomicfile"
	"github.com/korjwl1/wireguide/internal/config"
	"github.com/korjwl1/wireguide/internal/domain"
)

// ErrEditChanged means the staged sidecar would overwrite another edit.
// The GUI can prepare a fresh snapshot using the latest metadata.
var ErrEditChanged = errors.New("profile changed while preparing the update")

func editPaths(id string) (string, string) {
	base := ".wireguide-edit-" + id
	return base + ".tmp", base + "-meta.tmp"
}

// Check the original again after the RPC wait. A replacement of the same
// name must not receive an edit prepared for an older profile.
func (s *TunnelStore) profileDigest(root *os.Root, name string) (string, error) {
	f, err := s.openProfileFile(root, name+".conf")
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, config.MaxConfigSize+1))
	if err != nil {
		return "", err
	}
	if n > config.MaxConfigSize {
		return "", fmt.Errorf("profile exceeds %d bytes", config.MaxConfigSize)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// StageEdit writes private files as the GUI user. The helper can then publish
// them by rename under its connection lock without taking ownership of the
// user's files or opening a path on a potentially slow network share.
func (s *TunnelStore) StageEdit(cfg *domain.WireGuardConfig, file, sum string) (domain.ProfileEdit, func(), error) {
	var edit domain.ProfileEdit
	if err := ValidateTunnelName(cfg.Name); err != nil {
		return edit, nil, err
	}
	var id [16]byte
	rand.Read(id[:])
	edit = domain.ProfileEdit{Name: cfg.Name, ID: hex.EncodeToString(id[:]), WatchFile: file, WatchSHA256: sum}
	root, err := s.openRoot()
	if err != nil {
		return edit, nil, err
	}
	edit.Previous, err = s.profileDigest(root, edit.Name)
	if err != nil {
		root.Close()
		if file != "" && errors.Is(err, os.ErrNotExist) {
			err = ErrNotWatched
		}
		return edit, nil, err
	}
	conf, sidecar := editPaths(edit.ID)
	cleanup := func() {
		_ = root.Remove(conf)
		_ = root.Remove(sidecar)
		_ = root.Close()
	}
	if file != "" {
		meta, err := s.LoadMeta(cfg.Name)
		if err != nil || meta.WatchFile != file {
			cleanup()
			if err != nil {
				return edit, nil, err
			}
			return edit, nil, ErrNotWatched
		}
		meta.WatchSHA256 = sum
		data, err := json.MarshalIndent(meta, "", "  ")
		if err == nil {
			err = atomicfile.WriteInRoot(root, sidecar, data, 0600)
		}
		if err != nil {
			cleanup()
			return edit, nil, err
		}
	}
	if err := atomicfile.WriteInRoot(root, conf, []byte(config.Serialize(cfg)), 0600); err != nil {
		cleanup()
		return edit, nil, err
	}
	return edit, cleanup, nil
}

// CommitEdit publishes only an existing profile. Caller serializes against
// connection changes. The cross-process store lock serializes name, source
// and metadata checks with rename, delete and independent sidecar writers.
func (s *TunnelStore) CommitEdit(edit domain.ProfileEdit) error {
	if err := ValidateTunnelName(edit.Name); err != nil {
		return err
	}
	if len(edit.ID) != 32 {
		return fmt.Errorf("invalid profile edit identifier")
	}
	if _, err := hex.DecodeString(edit.ID); err != nil {
		return fmt.Errorf("invalid profile edit identifier")
	}
	unlock, err := s.lockWrite()
	if err != nil {
		return err
	}
	defer unlock()
	if !s.exists(edit.Name) {
		if edit.WatchFile != "" {
			return ErrNotWatched
		}
		return os.ErrNotExist
	}
	if variant, ok := s.caseVariantLocked(edit.Name); ok {
		// A new sidecar snapshot cannot resolve a persistent name conflict.
		return fmt.Errorf("tunnel %q conflicts with existing %q on case-insensitive filesystems", edit.Name, variant)
	}
	current, err := s.profileDigest(s.root, edit.Name)
	if err != nil {
		return err
	}
	if current != edit.Previous {
		return fmt.Errorf("profile changed before save, refresh and try again")
	}
	conf, sidecar := editPaths(edit.ID)
	f, err := s.openProfileFile(s.root, conf)
	if err != nil {
		return err
	}
	cfg, err := config.ParseReader(f)
	f.Close()
	if err != nil {
		return err
	}
	if !config.Validate(cfg).IsValid() {
		return fmt.Errorf("invalid profile update")
	}
	if edit.WatchFile != "" {
		meta, err := s.loadMetaLocked(edit.Name)
		if err != nil {
			return err
		}
		if meta.WatchFile != edit.WatchFile {
			return ErrNotWatched
		}
		meta.WatchSHA256 = edit.WatchSHA256
		want, err := json.MarshalIndent(meta, "", "  ")
		if err != nil {
			return err
		}
		f, err := s.openProfileFile(s.root, sidecar)
		if err != nil {
			return err
		}
		got, err := io.ReadAll(io.LimitReader(f, 1<<20+1))
		f.Close()
		if err != nil {
			return err
		}
		if len(got) > 1<<20 {
			return fmt.Errorf("metadata too large")
		}
		if !bytes.Equal(got, want) {
			return ErrEditChanged
		}
	}
	s.forgetAddresses(edit.Name)
	if err := atomicfile.PublishInRoot(s.root, conf, edit.Name+".conf"); err != nil {
		return err
	}
	if edit.WatchFile != "" {
		// On a partial failure keep the previous applied hash. The next
		// rescan will retry instead of mistaking the edit for complete.
		return atomicfile.PublishInRoot(s.root, sidecar, edit.Name+".meta.json")
	}
	return nil
}
