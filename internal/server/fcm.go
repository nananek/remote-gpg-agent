package server

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/nananek/remote-gpg-agent/internal/protocol"
	"github.com/nananek/remote-gpg-agent/internal/store"
)

// FCM は HTTP v1（サービスアカウントの JWT → OAuth2 → messages:send）で送る。
// 依存を増やさないため、JWT と送信は stdlib だけで組む。
type fcmServiceAccount struct {
	ProjectID   string `json:"project_id"`
	ClientEmail string `json:"client_email"`
	PrivateKey  string `json:"private_key"`
}

type fcmSender struct {
	acct   fcmServiceAccount
	key    *rsa.PrivateKey
	client *http.Client

	mu     sync.Mutex
	token  string
	expiry time.Time

	// テストで差し替える。
	tokenURL string
	sendURL  string
}

func loadFcmSender(path string) (*fcmSender, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var acct fcmServiceAccount
	if err := json.Unmarshal(raw, &acct); err != nil {
		return nil, fmt.Errorf("fcm credentials: %w", err)
	}
	if acct.ProjectID == "" || acct.ClientEmail == "" || acct.PrivateKey == "" {
		return nil, errors.New("fcm credentials: project_id, client_email and private_key are required")
	}
	block, _ := pem.Decode([]byte(acct.PrivateKey))
	if block == nil {
		return nil, errors.New("fcm credentials: private_key is not PEM")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("fcm credentials: %w", err)
	}
	key, ok := parsed.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("fcm credentials: private_key is not RSA")
	}
	return &fcmSender{
		acct:     acct,
		key:      key,
		client:   &http.Client{Timeout: 15 * time.Second},
		tokenURL: "https://oauth2.googleapis.com/token",
		sendURL:  "https://fcm.googleapis.com/v1/projects/" + acct.ProjectID + "/messages:send",
	}, nil
}

func (f *fcmSender) accessToken(ctx context.Context) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.token != "" && time.Now().Before(f.expiry.Add(-2*time.Minute)) {
		return f.token, nil
	}

	now := time.Now()
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`))
	claims, err := json.Marshal(map[string]any{
		"iss":   f.acct.ClientEmail,
		"scope": "https://www.googleapis.com/auth/firebase.messaging",
		"aud":   f.tokenURL,
		"iat":   now.Unix(),
		"exp":   now.Add(time.Hour).Unix(),
	})
	if err != nil {
		return "", err
	}
	signing := header + "." + base64.RawURLEncoding.EncodeToString(claims)
	digest := sha256.Sum256([]byte(signing))
	sig, err := rsa.SignPKCS1v15(rand.Reader, f.key, crypto.SHA256, digest[:])
	if err != nil {
		return "", err
	}
	assertion := signing + "." + base64.RawURLEncoding.EncodeToString(sig)

	form := "grant_type=" + "urn:ietf:params:oauth:grant-type:jwt-bearer" + "&assertion=" + assertion
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, f.tokenURL, bytes.NewBufferString(form))
	if err != nil {
		return "", err
	}
	req.Header.Set("content-type", "application/x-www-form-urlencoded")
	resp, err := f.client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("fcm token: HTTP %d: %s", resp.StatusCode, truncate(string(body), 200))
	}
	var out struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
	}
	if err := json.Unmarshal(body, &out); err != nil || out.AccessToken == "" {
		return "", fmt.Errorf("fcm token: bad response")
	}
	f.token = out.AccessToken
	f.expiry = now.Add(time.Duration(out.ExpiresIn) * time.Second)
	return f.token, nil
}

// send は 1 トークンへ送る。返り値は HTTP ステータス（404 はトークン失効）。
func (f *fcmSender) send(ctx context.Context, token string, data map[string]string) (int, error) {
	at, err := f.accessToken(ctx)
	if err != nil {
		return 0, err
	}
	payload, err := json.Marshal(map[string]any{
		"message": map[string]any{
			"token": token,
			"data":  data,
			"android": map[string]any{
				"priority": "high",
			},
		},
	})
	if err != nil {
		return 0, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, f.sendURL, bytes.NewReader(payload))
	if err != nil {
		return 0, err
	}
	req.Header.Set("authorization", "Bearer "+at)
	req.Header.Set("content-type", "application/json")
	resp, err := f.client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 16<<10))
	if resp.StatusCode != http.StatusOK {
		return resp.StatusCode, fmt.Errorf("fcm send: HTTP %d", resp.StatusCode)
	}
	return resp.StatusCode, nil
}

// handlePushSelfTest は、呼び出した端末自身にテスト通知を送る。
// アプリの通知設定から叩いて、FCM の登録と配信が生きているかを確かめる。
func (s *Server) handlePushSelfTest(w http.ResponseWriter, r *http.Request) {
	principal, err := s.principalFor(r)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "not authenticated")
		return
	}
	if s.fcm == nil {
		writeError(w, http.StatusServiceUnavailable, "サーバに FCM の資格情報がありません")
		return
	}
	tokens, err := store.ListFcmTokensForCredential(r.Context(), s.db, principal.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if len(tokens) == 0 {
		writeError(w, http.StatusConflict, "この端末は通知先を登録していません")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	sent := 0
	for _, t := range tokens {
		code, err := s.fcm.send(ctx, t.Token, map[string]string{
			"purpose":    "テスト通知",
			"clientName": "remote-gpg-agent",
			"id":         "self-test",
		})
		if err == nil && code >= 200 && code < 300 {
			sent++
		}
		if code == http.StatusNotFound {
			_ = store.DeleteFcmToken(ctx, s.db, t.Token)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"tokens": len(tokens), "sent": sent})
}

// notifyFCMCancel は、解決した要求の通知を端末から下げろと伝える。
// FCM に「通知を取り消す」API は無いので、データメッセージで合図する。
func (s *Server) notifyFCMCancel(row *store.Request) {
	if s.fcm == nil || row == nil {
		return
	}
	keyID := protocol.KeyIDFromFingerprint(row.KeyFingerprint)
	if keyID == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	tokens, err := store.ListFcmTokens(ctx, s.db)
	if err != nil {
		return
	}
	data := map[string]string{"op": "cancel", "id": row.ID}
	for _, t := range tokens {
		keys, err := s.keyIDsForPrincipal(ctx, t.CredentialID)
		if err != nil || !keys[keyID] {
			continue
		}
		code, err := s.fcm.send(ctx, t.Token, data)
		if err != nil && code == http.StatusNotFound {
			_ = store.DeleteFcmToken(ctx, s.db, t.Token)
		}
	}
}

// notifyFCM は署名要求を Android 端末へ知らせる。本文は目的とクライアント名だけ。
func (s *Server) notifyFCM(row *store.Request) {
	if s.fcm == nil {
		return
	}
	keyID := protocol.KeyIDFromFingerprint(row.KeyFingerprint)
	if keyID == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	tokens, err := store.ListFcmTokens(ctx, s.db)
	if err != nil {
		return
	}
	data := map[string]string{
		"purpose":    truncate(row.Purpose, 120),
		"clientName": truncate(row.ClientName, 120),
		"id":         row.ID,
	}
	for _, t := range tokens {
		keys, err := s.keyIDsForPrincipal(ctx, t.CredentialID)
		if err != nil || !keys[keyID] {
			continue
		}
		code, err := s.fcm.send(ctx, t.Token, data)
		if err != nil && code == http.StatusNotFound {
			_ = store.DeleteFcmToken(ctx, s.db, t.Token)
		}
	}
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

func (s *Server) handleRegisterFcmToken(w http.ResponseWriter, r *http.Request) {
	p, err := s.principalFor(r)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "not authenticated")
		return
	}
	var in struct {
		Token string `json:"token"`
		Label string `json:"label"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&in); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}
	if in.Token == "" || len(in.Token) > 4096 {
		writeError(w, http.StatusBadRequest, "token is required")
		return
	}
	if s.fcm == nil {
		writeError(w, http.StatusServiceUnavailable, "FCM is not configured")
		return
	}
	if err := store.UpsertFcmToken(r.Context(), s.db, store.FcmToken{
		Token: in.Token, CredentialID: p.ID, Label: in.Label,
	}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// assetLinks は Android アプリをこの origin に結びつける（パスキーの rpId 用）。
func (s *Server) assetLinks(w http.ResponseWriter, r *http.Request) {
	if s.cfg.AndroidPackage == "" || s.cfg.AndroidCertSHA256 == "" {
		writeError(w, http.StatusNotFound, "not configured")
		return
	}
	body := []map[string]any{{
		"relation": []string{
			"delegate_permission/common.handle_all_urls",
			"delegate_permission/common.use_as_webauthn_asset",
		},
		"target": map[string]any{
			"namespace":                "android_app",
			"package_name":             s.cfg.AndroidPackage,
			"sha256_cert_fingerprints": []string{s.cfg.AndroidCertSHA256},
		},
	}}
	w.Header().Set("content-type", "application/json")
	w.Header().Set("cache-control", "public, max-age=3600")
	_ = json.NewEncoder(w).Encode(body)
}
