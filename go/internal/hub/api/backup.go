package api

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http"

	"github.com/yotelohago/paddock/go/internal/hub/backup"
	"github.com/yotelohago/paddock/go/internal/hub/store"
)

// Hub backup export (SPEC §8, §25 "move to an always-on machine").

type backupRequest struct {
	Passphrase string `json:"passphrase"`
}

func (s *Server) postBackup(w http.ResponseWriter, r *http.Request) {
	if s.Backup == nil {
		writeError(w, http.StatusNotImplemented, "backups are not available on this hub")
		return
	}
	var req backupRequest
	if !decode(w, r, &req) {
		return
	}
	if len(req.Passphrase) < backup.MinPassphrase {
		writeError(w, http.StatusBadRequest, backup.ErrShort.Error())
		return
	}
	ctx := r.Context()
	ms, err := s.Store.ListMachines(ctx)
	if err != nil {
		internalError(w, err)
		return
	}
	now := s.Clock.Now()
	h := backup.Header{CreatedAt: now.UTC(), HubID: s.Commands.HubID, Fingerprint: s.Fingerprint, Machines: len(ms)}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="paddock-hub-%s.paddockbackup"`, now.Format("2006-01-02")))
	// Once streaming starts the status is 200; a failure midway leaves a
	// truncated file, which restore detects (the final chunk is authenticated).
	if err := s.Backup(ctx, w, h, req.Passphrase); err != nil {
		if errors.Is(err, backup.ErrShort) {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		slog.Error("hub backup failed", "err", err)
		return
	}
	actor, _ := s.Admin.Authenticate(r)
	summary := fmt.Sprintf("exported an encrypted hub backup (%d machines)", len(ms))
	s.Store.AddAudit(ctx, store.Audit{At: now, Actor: actor, Action: "hub.backup", Summary: &summary})
	slog.Info("hub backup exported", "machines", len(ms))
}
