package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/nananek/remote-gpg-agent/internal/protocol"
	"github.com/nananek/remote-gpg-agent/internal/store"
)

var errUnauthorized = errors.New("not authenticated")

// principal は承認 API を叩いている相手。PWA（パスキー）か、登録済みの端末（Bearer）。
// 見える要求は Keys の範囲だけ（どちらも「その鍵を解錠できるか」で決まる）。
type principal struct {
	ID     string
	Keys   map[string]bool
	Device bool
}

func (p principal) canSign(fingerprint string) bool {
	keyID := protocol.KeyIDFromFingerprint(fingerprint)
	return keyID != "" && p.Keys[keyID]
}

func bearerToken(r *http.Request) string {
	h := r.Header.Get("Authorization")
	const prefix = "Bearer "
	if len(h) <= len(prefix) || !strings.EqualFold(h[:len(prefix)], prefix) {
		return ""
	}
	return strings.TrimSpace(h[len(prefix):])
}

func tokenHash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// principalFor は Authorization: Bearer を先に見て、無ければセッション Cookie を使う。
func (s *Server) principalFor(r *http.Request) (principal, error) {
	if token := bearerToken(r); token != "" {
		d, err := store.FindDeviceByTokenHash(r.Context(), s.db, tokenHash(token))
		if err != nil {
			return principal{}, errUnauthorized
		}
		keys := make(map[string]bool, len(d.KeyIDs))
		for _, k := range d.KeyIDs {
			keys[k] = true
		}
		return principal{ID: protocol.DevicePrincipalPrefix + d.DeviceID, Keys: keys, Device: true}, nil
	}
	credID, err := s.sessionCredential(r)
	if err != nil {
		return principal{}, errUnauthorized
	}
	keys, err := store.KeyIDsForCredential(r.Context(), s.db, credID)
	if err != nil {
		return principal{}, err
	}
	return principal{ID: credID, Keys: keys}, nil
}

// keyIDsForPrincipal は通知の可視範囲を引く（Web Push は credential、FCM はデバイスも来る）。
func (s *Server) keyIDsForPrincipal(ctx context.Context, id string) (map[string]bool, error) {
	if strings.HasPrefix(id, protocol.DevicePrincipalPrefix) {
		d, err := store.GetDevice(ctx, s.db, strings.TrimPrefix(id, protocol.DevicePrincipalPrefix))
		if err != nil {
			return nil, err
		}
		keys := make(map[string]bool, len(d.KeyIDs))
		for _, k := range d.KeyIDs {
			keys[k] = true
		}
		return keys, nil
	}
	return store.KeyIDsForCredential(ctx, s.db, id)
}

func randomB64(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func validDeviceToken(s string) bool {
	if len(s) < 32 || len(s) > 64 {
		return false
	}
	for _, r := range s {
		if (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			continue
		}
		return false
	}
	return true
}

// handleDeviceEnroll は PWA（解錠済み）が、デバイス鍵で包んだ鍵とトークンを預ける。
func (s *Server) handleDeviceEnroll(w http.ResponseWriter, r *http.Request) {
	if _, err := s.sessionCredential(r); err != nil {
		writeError(w, http.StatusUnauthorized, "not authenticated")
		return
	}
	// 取りに来られなかった登録を先に掃除する（トークンは誰も持っていない）。
	_, _ = store.PrunePendingDevices(r.Context(), s.db, time.Now().UTC())
	var in protocol.DeviceEnrollRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, protocol.MaxDeviceBlobBytes+4096)).Decode(&in); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}
	if in.BlobB64 == "" || len(in.BlobB64) > protocol.MaxDeviceBlobBytes {
		writeError(w, http.StatusBadRequest, "blobB64 is required and must be small")
		return
	}
	if len(in.KeyIDs) == 0 {
		writeError(w, http.StatusBadRequest, "keyIds is required")
		return
	}
	if !validDeviceToken(in.Token) {
		writeError(w, http.StatusBadRequest, "token is required and must be a 32-64 char url-safe secret")
		return
	}
	seen := map[string]bool{}
	for _, id := range in.KeyIDs {
		if id == "" || seen[id] {
			writeError(w, http.StatusBadRequest, "keyIds must be unique and non-empty")
			return
		}
		seen[id] = true
		if _, err := store.GetKeyByID(r.Context(), s.db, id); err != nil {
			writeError(w, http.StatusBadRequest, "unknown key "+id)
			return
		}
	}
	deviceID, err := randomB64(protocol.DeviceIDBytes)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	fetchToken, err := randomB64(protocol.DeviceTokenBytes)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	now := time.Now().UTC()
	label := in.Label
	if label == "" {
		label = "android"
	}
	if err := store.PutDevice(r.Context(), s.db, store.Device{
		DeviceID:       deviceID,
		TokenHash:      tokenHash(in.Token),
		FetchTokenHash: tokenHash(fetchToken),
		Label:          label,
		KeyIDs:         in.KeyIDs,
		BlobB64:        in.BlobB64,
		BlobExpiresAt:  now.Add(protocol.DeviceBlobTTL),
		CreatedAt:      now,
	}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, protocol.DeviceEnrollResponse{
		DeviceID:   deviceID,
		FetchToken: fetchToken,
		ExpiresAt:  now.Add(protocol.DeviceBlobTTL).Format(time.RFC3339),
	})
}

// handleDeviceBlob は登録した端末が、自分宛のブロブを 1 回だけ取りに来る。
// Bearer は承認 API のデバイストークンではなく、登録時に発行した短命の
// fetchToken だけを受け付ける。fetchToken は取得時に消える。
func (s *Server) handleDeviceBlob(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	token := bearerToken(r)
	if token == "" {
		writeError(w, http.StatusUnauthorized, "not authenticated")
		return
	}
	d, err := store.FindDeviceByFetchTokenHash(r.Context(), s.db, tokenHash(token))
	if err != nil || d.DeviceID != id {
		writeError(w, http.StatusUnauthorized, "not authenticated")
		return
	}
	taken, err := store.TakeDeviceBlob(r.Context(), s.db, id, time.Now().UTC())
	if err != nil {
		writeError(w, http.StatusGone, "no pending blob")
		return
	}
	writeJSON(w, http.StatusOK, protocol.DeviceBlobResponse{Label: taken.Label, BlobB64: taken.BlobB64})
}

// handleDeviceList は登録済みの端末を返す（PWA の設定画面で取り消せるように）。
func (s *Server) handleDeviceList(w http.ResponseWriter, r *http.Request) {
	if _, err := s.sessionCredential(r); err != nil {
		writeError(w, http.StatusUnauthorized, "not authenticated")
		return
	}
	now := time.Now().UTC()
	_, _ = store.PrunePendingDevices(r.Context(), s.db, now)
	devices, err := store.ListDevices(r.Context(), s.db)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	out := make([]map[string]any, 0, len(devices))
	for _, d := range devices {
		out = append(out, map[string]any{
			"deviceId":  d.DeviceID,
			"label":     d.Label,
			"keyIds":    d.KeyIDs,
			"createdAt": d.CreatedAt.Format(time.RFC3339),
			// pending は「まだアプリが取りに来ていない」＝ 登録が終わっていない。
			"pending": d.BlobB64 != "" && now.Before(d.BlobExpiresAt),
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"devices": out})
}

// handleDeviceDelete は PWA から端末の登録を取り消す（紛失時）。
func (s *Server) handleDeviceDelete(w http.ResponseWriter, r *http.Request) {
	if _, err := s.sessionCredential(r); err != nil {
		writeError(w, http.StatusUnauthorized, "not authenticated")
		return
	}
	id := r.PathValue("id")
	if err := store.DeleteDevice(r.Context(), s.db, id); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}
