package api

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/yotelohago/paddock/go/internal/hub/backup"
	"github.com/yotelohago/paddock/go/internal/hub/commands"
	"github.com/yotelohago/paddock/go/internal/hub/store"
	"github.com/yotelohago/paddock/go/internal/protocol"
	"github.com/yotelohago/paddock/go/internal/signing"
)

// Hub backup export (SPEC §8, §25 "move to an always-on machine").
//
// A backup holds the hub's TLS key, the vault document and every
// third-party secret (notification channels, AWS), so it takes more than an
// admin token: the caller must be an owner (manageAccess), and the request
// must be signed by that owner's own admin key (protocol.BackupPayload,
// Touch ID on the device), single use and short-lived. The static admin
// token can't sign: on the hub's own machine, `paddock hub backup`.

// backupMaxWindow is the longest a signed backup request may be valid.
const backupMaxWindow = 10 * time.Minute

// usedBackupRequests remembers signed backup request ids until they expire,
// so one can't be replayed (a restart forgets them; the window is short).
type usedBackupRequests struct {
	mu   sync.Mutex
	seen map[string]time.Time // request id → expiry
}

// use reports whether id is new, and remembers it until expires.
func (u *usedBackupRequests) use(id string, expires, now time.Time) bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.seen == nil {
		u.seen = map[string]time.Time{}
	}
	for k, exp := range u.seen {
		if now.After(exp) {
			delete(u.seen, k)
		}
	}
	if _, ok := u.seen[id]; ok {
		return false
	}
	u.seen[id] = expires
	return true
}

func (s *Server) postBackup(w http.ResponseWriter, r *http.Request) {
	if s.Backup == nil {
		writeError(w, http.StatusNotImplemented, "backups are not available on this hub")
		return
	}
	var req protocol.BackupRequest
	if !decode(w, r, &req) {
		return
	}
	if len(req.Passphrase) < backup.MinPassphrase {
		writeError(w, http.StatusBadRequest, backup.ErrShort.Error())
		return
	}
	caller, ok := principal(r).Device()
	if !ok {
		writeError(w, http.StatusForbidden, "a backup needs a request signed by an owner's admin device; on the hub's machine, use `paddock hub backup`")
		return
	}
	if req.Request == nil {
		writeError(w, http.StatusBadRequest, "a backup needs a signed request (request): update the admin app")
		return
	}
	ctx := r.Context()
	kr, keys, err := s.Commands.Keyring(ctx)
	if err != nil {
		internalError(w, err)
		return
	}
	p, err := kr.VerifyBackup(*req.Request)
	switch {
	case errors.Is(err, signing.ErrUnknownKey), errors.Is(err, signing.ErrBadSignature):
		writeError(w, http.StatusForbidden, "the backup request must be signed by an approved admin device")
		return
	case err != nil:
		writeError(w, http.StatusBadRequest, "invalid backup request: "+err.Error())
		return
	}
	now := s.Clock.Now()
	role, _ := commands.SignerRole(keys, req.Request.KeyID)
	switch {
	case req.Request.KeyID != caller:
		writeError(w, http.StatusForbidden, "the backup request must be signed by this device's own admin key")
		return
	case !protocol.RightsOf(role).ManageAccess:
		writeError(w, http.StatusForbidden, fmt.Sprintf("role: only an owner can export a hub backup (the signer is %s)", role))
		return
	case p.HubID != s.Commands.HubID:
		writeError(w, http.StatusBadRequest, "the backup request is for a different hub")
		return
	case p.ExpiresAt.Sub(p.IssuedAt) > backupMaxWindow:
		writeError(w, http.StatusBadRequest, "the backup request is valid for too long (at most 10 minutes)")
		return
	}
	if why := signing.CheckWindow(p.IssuedAt, p.ExpiresAt, now); why != "" {
		writeError(w, http.StatusBadRequest, "backup request "+why+" (check this device's clock)")
		return
	}
	want := protocol.BackupPassphraseDigest(s.Commands.HubID, req.Passphrase)
	if subtle.ConstantTimeCompare([]byte(want), []byte(p.PassphraseSHA256)) != 1 {
		writeError(w, http.StatusBadRequest, "the backup request was signed for another passphrase")
		return
	}
	if !s.backupRequests.use(p.RequestID, p.ExpiresAt, now) {
		writeError(w, http.StatusConflict, "this backup request was already used: sign a new one")
		return
	}
	ms, err := s.Store.ListMachines(ctx)
	if err != nil {
		internalError(w, err)
		return
	}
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
	summary := fmt.Sprintf("exported an encrypted hub backup (%d machines)", len(ms))
	s.Store.AddAudit(ctx, store.Audit{At: now, Actor: principal(r).Actor, Action: "hub.backup", Summary: &summary})
	slog.Info("hub backup exported", "machines", len(ms))
}
