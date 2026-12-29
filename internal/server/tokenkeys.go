package server

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"

	"github.com/nananek/remote-gpg-agent/internal/pgpverify"
	"github.com/nananek/remote-gpg-agent/internal/protocol"
	"github.com/nananek/remote-gpg-agent/internal/store"
)

const (
	tokenKeyChallengeKind = "token-key"
	tokenKeyChallengeTTL  = 5 * time.Minute
)

func (s *Server) registerTokenKeyRoutes(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/v1/token-keys/challenge", s.handleTokenKeyChallenge)
	mux.HandleFunc("POST /api/v1/token-keys", s.handleRegisterTokenKey)
}

type tokenKeyChallengePayload struct {
	DeviceID string `json:"deviceId"`
	NonceB64 string `json:"nonceB64"`
}

func deviceIDForPrincipal(p principal) string {
	return strings.TrimPrefix(p.ID, protocol.DevicePrincipalPrefix)
}

// handleTokenKeyChallenge は Android 端末が token 鍵の登録に使う使い捨て nonce を発行する。
func (s *Server) handleTokenKeyChallenge(w http.ResponseWriter, r *http.Request) {
	p, err := s.principalFor(r)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "not authenticated")
		return
	}
	if !p.Device {
		writeError(w, http.StatusForbidden, "device token required")
		return
	}
	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	payload, err := json.Marshal(tokenKeyChallengePayload{
		DeviceID: deviceIDForPrincipal(p),
		NonceB64: base64.StdEncoding.EncodeToString(nonce),
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	challengeID, err := store.SaveChallenge(r.Context(), s.db,
		tokenKeyChallengeKind, payload, tokenKeyChallengeTTL)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, protocol.TokenKeyChallengeResponse{
		ChallengeID: challengeID,
		NonceB64:    base64.StdEncoding.EncodeToString(nonce),
		ExpiresAt:   time.Now().UTC().Add(tokenKeyChallengeTTL).Format(time.RFC3339),
	})
}

// handleRegisterTokenKey は所持証明付きの token 鍵（セキュリティキー鍵）を登録する。
func (s *Server) handleRegisterTokenKey(w http.ResponseWriter, r *http.Request) {
	p, err := s.principalFor(r)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "not authenticated")
		return
	}
	if !p.Device {
		writeError(w, http.StatusForbidden, "device token required")
		return
	}
	var in protocol.TokenKeyRegisterRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&in); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}
	raw, err := store.TakeChallenge(r.Context(), s.db, in.ChallengeID, tokenKeyChallengeKind)
	if err != nil {
		writeError(w, http.StatusBadRequest, "unknown or expired challenge")
		return
	}
	var ch tokenKeyChallengePayload
	if err := json.Unmarshal(raw, &ch); err != nil {
		writeError(w, http.StatusBadRequest, "corrupt challenge")
		return
	}
	deviceID := deviceIDForPrincipal(p)
	if ch.DeviceID != deviceID {
		writeError(w, http.StatusBadRequest, "challenge does not belong to this device")
		return
	}
	block, err := armor.Decode(strings.NewReader(in.PublicKeyArmored))
	if err != nil || block.Type != openpgp.PublicKeyType {
		writeError(w, http.StatusBadRequest, "publicKeyArmored must be a PGP PUBLIC KEY BLOCK")
		return
	}
	el, err := openpgp.ReadKeyRing(block.Body)
	if err != nil || len(el) != 1 || entityHasPrivateKey(el[0]) {
		writeError(w, http.StatusBadRequest, "publicKeyArmored must contain exactly one public key")
		return
	}
	fingerprint := strings.ToUpper(hex.EncodeToString(el[0].PrimaryKey.Fingerprint[:]))
	keyID := protocol.KeyIDFromFingerprint(fingerprint)
	if keyID == "" {
		writeError(w, http.StatusBadRequest, "publicKeyArmored has an unsupported fingerprint")
		return
	}
	msg := protocol.TokenKeyProofMessage(in.ChallengeID, ch.NonceB64, fingerprint, keyID)
	if err := pgpverify.ArmoredDetached(in.PublicKeyArmored, fingerprint, msg, in.ProofArmored); err != nil {
		writeError(w, http.StatusBadRequest, "proof does not verify")
		return
	}
	label := truncateRunes(strings.TrimSpace(in.Label), 200)
	if label == "" {
		label = fingerprint[len(fingerprint)-16:]
	}
	if err := store.UpsertTokenKey(r.Context(), s.db, protocol.KeyMeta{
		KeyID: keyID, Fingerprint: fingerprint, Label: label,
		PublicKeyArmored: in.PublicKeyArmored, Signer: protocol.SignerToken,
	}); err != nil {
		if errors.Is(err, store.ErrVaultKeyExists) {
			writeError(w, http.StatusConflict, "key already exists as a vault key")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := store.AddDeviceKeyID(r.Context(), s.db, deviceID, keyID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "unknown device")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, protocol.TokenKeyRegisterResponse{
		KeyID: keyID, Fingerprint: fingerprint, Signer: protocol.SignerToken,
	})
}

// entityHasPrivateKey は公開鍵としてだけ保存すべき Entity に秘密鍵材料が無いか確かめる。
func entityHasPrivateKey(e *openpgp.Entity) bool {
	if e.PrivateKey != nil {
		return true
	}
	for _, sk := range e.Subkeys {
		if sk.PrivateKey != nil {
			return true
		}
	}
	return false
}

// truncateRunes は UTF-8 の文字単位で max 文字に切詰める。
func truncateRunes(s string, max int) string {
	if max <= 0 {
		return ""
	}
	rs := []rune(s)
	if len(rs) <= max {
		return s
	}
	return string(rs[:max])
}
