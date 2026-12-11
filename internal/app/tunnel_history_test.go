package app

import (
	"testing"
)

func TestClosedHistoryIgnoresLateStatus(t *testing.T) {
	h := newTestHistoryStore(t)
	s := &TunnelService{historyStore: h}
	s.CloseHistorySessions("app_quit")
	s.ReconcileHistoryFromStatus([]string{"late-status"}, nil, nil, "")
	if rows := h.GetAll(); len(rows) != 0 {
		t.Fatalf("status received during shutdown reopened history: %+v", rows)
	}
}
