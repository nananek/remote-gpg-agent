package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/SherClockHolmes/webpush-go"

	"github.com/nananek/remote-gpg-agent/internal/protocol"
	"github.com/nananek/remote-gpg-agent/internal/store"
)

func (k testPGPKey) signDetached(t *testing.T, data []byte) string {
	t.Helper()
	el, err := openpgp.ReadArmoredKeyRing(strings.NewReader(k.secretArmored))
	if err != nil {
		t.Fatal(err)
	}
	var sig bytes.Buffer
	if err := openpgp.ArmoredDetachSign(&sig, el[0], bytes.NewReader(data), nil); err != nil {
		t.Fatal(err)
	}
	return sig.String()
}

type tokenKeyEnv struct {
	h        *testStack
	pwa      *http.Client
	devID    string
	devToken string
	key      testPGPKey
}

func newTokenKeyEnv(t *testing.T) tokenKeyEnv {
	t.Helper()
	h := newTestServer(t)
	seedKey(t, h)
	sid, err := createSessionFor(t, h, "cred-a")
	if err != nil {
		t.Fatal(err)
	}
	pwa := h.pwaClient(t)
	setCookie(t, pwa, h, sid)
	vaultKeyID := protocol.KeyIDFromFingerprint(fprForTest)
	devID, devToken := enrollDevice(t, h, pwa, []string{vaultKeyID}, "Zm9v")
	return tokenKeyEnv{
		h: h, pwa: pwa, devID: devID, devToken: devToken, key: newTestPGPKey(t),
	}
}

func ensureTokenKeyChallenge(t *testing.T, h *testStack, c *http.Client, token string) (string, string) {
	t.Helper()
	resp, body := pwaPost(t, c, h.webURL("/api/v1/token-keys/challenge"), map[string]any{},
		map[string]string{"Authorization": "Bearer " + token})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("challenge status = %d (%v)", resp.StatusCode, body)
	}
	id, _ := body["challengeId"].(string)
	nonce, _ := body["nonceB64"].(string)
	expiresAt, _ := body["expiresAt"].(string)
	if id == "" || nonce == "" || expiresAt == "" {
		t.Fatalf("challenge response is incomplete: %v", body)
	}
	if _, err := time.Parse(time.RFC3339, expiresAt); err != nil {
		t.Fatalf("expiresAt is not RFC3339: %q (%v)", expiresAt, err)
	}
	return id, nonce
}

func tokenRegisterBody(t *testing.T, k testPGPKey, challengeID, nonce, label, proof string) map[string]any {
	t.Helper()
	if proof == "" {
		keyID := protocol.KeyIDFromFingerprint(k.fpr)
		proof = k.signDetached(t, protocol.TokenKeyProofMessage(challengeID, nonce, k.fpr, keyID))
	}
	return map[string]any{
		"challengeId":      challengeID,
		"label":            label,
		"publicKeyArmored": k.publicArmored,
		"proofArmored":     proof,
	}
}

func postTokenRegister(t *testing.T, h *testStack, c *http.Client, token string, body map[string]any) (*http.Response, map[string]any) {
	t.Helper()
	return pwaPost(t, c, h.webURL("/api/v1/token-keys"), body,
		map[string]string{"Authorization": "Bearer " + token})
}

func (env tokenKeyEnv) register(t *testing.T, label string) protocol.TokenKeyRegisterResponse {
	t.Helper()
	c := env.h.webClient()
	challengeID, nonce := ensureTokenKeyChallenge(t, env.h, c, env.devToken)
	resp, body := postTokenRegister(t, env.h, c, env.devToken,
		tokenRegisterBody(t, env.key, challengeID, nonce, label, ""))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("register status = %d (%v)", resp.StatusCode, body)
	}
	out := protocol.TokenKeyRegisterResponse{
		KeyID:       strField(body, "keyId"),
		Fingerprint: strField(body, "fingerprint"),
		Signer:      strField(body, "signer"),
	}
	if out.KeyID == "" || out.Fingerprint == "" || out.Signer == "" {
		t.Fatalf("register response is incomplete: %v", body)
	}
	return out
}

func strField(m map[string]any, key string) string {
	s, _ := m[key].(string)
	return s
}

func TestTokenKeyRegisterAndVisibility(t *testing.T) {
	h := newTestServer(t)
	seedKey(t, h)
	sid, err := createSessionFor(t, h, "cred-a")
	if err != nil {
		t.Fatal(err)
	}
	pwa := h.pwaClient(t)
	setCookie(t, pwa, h, sid)
	vaultKeyID := protocol.KeyIDFromFingerprint(fprForTest)
	devA, tokenA := enrollDevice(t, h, pwa, []string{vaultKeyID}, "Zm9v")
	devB, tokenB := enrollDevice(t, h, pwa, []string{vaultKeyID}, "YmFy")

	key := newTestPGPKey(t)
	c := h.webClient()
	challengeID, nonce := ensureTokenKeyChallenge(t, h, c, tokenA)
	resp, body := postTokenRegister(t, h, c, tokenA,
		tokenRegisterBody(t, key, challengeID, nonce, "YubiKey 5", ""))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("register status = %d (%v)", resp.StatusCode, body)
	}
	keyID := protocol.KeyIDFromFingerprint(key.fpr)
	if strField(body, "keyId") != keyID ||
		strField(body, "fingerprint") != key.fpr ||
		strField(body, "signer") != protocol.SignerToken {
		t.Fatalf("register response = %v", body)
	}

	// /api/v1/keys に signer=token で載り、vault 鍵は空のまま。
	keysResp, err := h.mtlsClient(t).Get(h.clientURL("/api/v1/keys"))
	if err != nil {
		t.Fatal(err)
	}
	var list struct {
		Keys []protocol.KeyMeta `json:"keys"`
	}
	if err := json.NewDecoder(keysResp.Body).Decode(&list); err != nil {
		t.Fatal(err)
	}
	keysResp.Body.Close()
	found := false
	for _, k := range list.Keys {
		if k.Fingerprint == key.fpr {
			found = k.Signer == protocol.SignerToken && k.Label == "YubiKey 5"
		} else if k.Signer != "" {
			t.Fatalf("vault key must not have signer: %+v", k)
		}
	}
	if !found {
		t.Fatalf("token key missing from /api/v1/keys: %+v", list.Keys)
	}

	// 登録した端末の可視範囲にだけ、token 鍵要求が見える。
	respReq, raw := postJSON(t, h.mtlsClient(t), h.clientURL("/api/v1/requests"), protocol.CreateSignRequest{
		Purpose: "git-commit", Description: "token request", KeyFingerprint: key.fpr,
		Mode: protocol.SignModeData, DataB64: base64.StdEncoding.EncodeToString([]byte("hello token")),
	})
	if respReq.StatusCode != http.StatusCreated {
		t.Fatalf("create request: %d %s", respReq.StatusCode, raw)
	}
	var created protocol.CreateSignRequestResponse
	if err := json.Unmarshal(raw, &created); err != nil {
		t.Fatal(err)
	}

	respA, bodyA := getWithToken(t, c, h.webURL("/api/v1/requests"), tokenA)
	if respA.StatusCode != http.StatusOK {
		t.Fatalf("device A pending: %d", respA.StatusCode)
	}
	listA, _ := bodyA["requests"].([]any)
	if len(listA) != 1 || listA[0].(map[string]any)["id"] != created.ID {
		t.Fatalf("device A sees %v", listA)
	}
	respB, bodyB := getWithToken(t, c, h.webURL("/api/v1/requests"), tokenB)
	if respB.StatusCode != http.StatusOK {
		t.Fatalf("device B pending: %d", respB.StatusCode)
	}
	if listB, _ := bodyB["requests"].([]any); len(listB) != 0 {
		t.Fatalf("device B must not see token key request: %v", listB)
	}
	_, pwaBody := pwaGet(t, pwa, h.webURL("/api/v1/requests"))
	if listP, _ := pwaBody["requests"].([]any); len(listP) != 0 {
		t.Fatalf("PWA must not see token key request: %v", listP)
	}

	// device には token 鍵が追加され、別 device には追加されない。
	dA, err := store.GetDevice(context.Background(), h.server.db, devA)
	if err != nil {
		t.Fatal(err)
	}
	hasA := false
	for _, id := range dA.KeyIDs {
		if id == keyID {
			hasA = true
		}
	}
	if !hasA {
		t.Fatalf("device A keyIds = %v", dA.KeyIDs)
	}
	dB, err := store.GetDevice(context.Background(), h.server.db, devB)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range dB.KeyIDs {
		if id == keyID {
			t.Fatalf("device B must not gain token key: %v", dB.KeyIDs)
		}
	}
}

func TestTokenKeyEndpointsRequireDevice(t *testing.T) {
	h := newTestServer(t)
	seedKey(t, h)
	sid, err := createSessionFor(t, h, "cred-a")
	if err != nil {
		t.Fatal(err)
	}
	c := h.pwaClient(t)
	setCookie(t, c, h, sid)

	resp, body := pwaPost(t, c, h.webURL("/api/v1/token-keys/challenge"), map[string]any{}, nil)
	if resp.StatusCode != http.StatusForbidden || body["error"] != "device token required" {
		t.Fatalf("session challenge: %d %v", resp.StatusCode, body)
	}
	resp, body = pwaPost(t, c, h.webURL("/api/v1/token-keys"), map[string]any{
		"challengeId": "x",
	}, nil)
	if resp.StatusCode != http.StatusForbidden || body["error"] != "device token required" {
		t.Fatalf("session register: %d %v", resp.StatusCode, body)
	}
}

func TestTokenKeyChallengeRejectsOtherDevice(t *testing.T) {
	h := newTestServer(t)
	seedKey(t, h)
	sid, err := createSessionFor(t, h, "cred-a")
	if err != nil {
		t.Fatal(err)
	}
	pwa := h.pwaClient(t)
	setCookie(t, pwa, h, sid)
	keyID := protocol.KeyIDFromFingerprint(fprForTest)
	_, tokenA := enrollDevice(t, h, pwa, []string{keyID}, "Zm9v")
	_, tokenB := enrollDevice(t, h, pwa, []string{keyID}, "YmFy")

	key := newTestPGPKey(t)
	c := h.webClient()
	challengeID, nonce := ensureTokenKeyChallenge(t, h, c, tokenA)
	body := tokenRegisterBody(t, key, challengeID, nonce, "card", "")
	resp, out := postTokenRegister(t, h, c, tokenB, body)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("other device register: %d %v", resp.StatusCode, out)
	}
	if _, err := store.GetKeyByFingerprint(context.Background(), h.server.db, key.fpr); err == nil {
		t.Fatal("rejected registration must not store the key")
	}
	// 誤った端末の試行でチャレンジは消費済みになる。
	resp, out = postTokenRegister(t, h, c, tokenA, body)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("consumed challenge must be rejected: %d %v", resp.StatusCode, out)
	}
}

func TestTokenKeyRejectsPrivateKeyArmored(t *testing.T) {
	env := newTokenKeyEnv(t)
	c := env.h.webClient()
	challengeID, nonce := ensureTokenKeyChallenge(t, env.h, c, env.devToken)
	body := tokenRegisterBody(t, env.key, challengeID, nonce, "card", "")
	// 所持証明は正しく付けても、秘密鍵 armored の登録は拒否する。
	body["publicKeyArmored"] = env.key.secretArmored
	resp, out := postTokenRegister(t, env.h, c, env.devToken, body)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("private key register: %d %v", resp.StatusCode, out)
	}
	if _, err := store.GetKeyByFingerprint(context.Background(), env.h.server.db, env.key.fpr); err == nil {
		t.Fatal("private key must not be stored")
	}
	dev, err := store.GetDevice(context.Background(), env.h.server.db, env.devID)
	if err != nil {
		t.Fatal(err)
	}
	keyID := protocol.KeyIDFromFingerprint(env.key.fpr)
	for _, id := range dev.KeyIDs {
		if id == keyID {
			t.Fatalf("rejected private key must not be added to device: %v", dev.KeyIDs)
		}
	}
}

func TestTokenKeyProofFailureConsumesChallenge(t *testing.T) {
	env := newTokenKeyEnv(t)
	h := env.h
	c := h.webClient()
	other := newTestPGPKey(t)
	keyID := protocol.KeyIDFromFingerprint(env.key.fpr)

	for _, tc := range []struct {
		name  string
		proof func(challengeID, nonce string) string
	}{
		{
			name: "tampered proof",
			proof: func(challengeID, nonce string) string {
				return env.key.signDetached(t, []byte(
					string(protocol.TokenKeyProofMessage(challengeID, nonce, env.key.fpr, keyID))+"\n"))
			},
		},
		{
			name: "other key proof",
			proof: func(challengeID, nonce string) string {
				return other.signDetached(t, protocol.TokenKeyProofMessage(
					challengeID, nonce, env.key.fpr, keyID))
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			challengeID, nonce := ensureTokenKeyChallenge(t, h, c, env.devToken)
			bad := tokenRegisterBody(t, env.key, challengeID, nonce, "card", tc.proof(challengeID, nonce))
			resp, body := postTokenRegister(t, h, c, env.devToken, bad)
			if resp.StatusCode != http.StatusBadRequest || body["error"] != "proof does not verify" {
				t.Fatalf("bad proof: %d %v", resp.StatusCode, body)
			}
			if _, err := store.GetKeyByFingerprint(context.Background(), h.server.db, env.key.fpr); err == nil {
				t.Fatal("key must not be stored after bad proof")
			}
			good := tokenRegisterBody(t, env.key, challengeID, nonce, "card", "")
			resp, body = postTokenRegister(t, h, c, env.devToken, good)
			if resp.StatusCode != http.StatusBadRequest || body["error"] != "unknown or expired challenge" {
				t.Fatalf("challenge must be single-use: %d %v", resp.StatusCode, body)
			}
		})
	}
}

func TestTokenKeyRejectsVaultCollision(t *testing.T) {
	h := newTestServer(t)
	seedKey(t, h)
	key := newTestPGPKey(t)
	keyID := protocol.KeyIDFromFingerprint(key.fpr)
	if err := store.UpsertKey(context.Background(), h.server.db, protocol.KeyMeta{
		KeyID: keyID, Fingerprint: key.fpr, Label: "vault", PublicKeyArmored: key.publicArmored,
	}, protocol.Envelope{
		CredentialID: "cred-a", KeyID: keyID,
		HKDFSaltB64: "AA", IVB64: "BB", CiphertextB64: "CC",
	}); err != nil {
		t.Fatal(err)
	}
	sid, err := createSessionFor(t, h, "cred-a")
	if err != nil {
		t.Fatal(err)
	}
	pwa := h.pwaClient(t)
	setCookie(t, pwa, h, sid)
	vaultKeyID := protocol.KeyIDFromFingerprint(fprForTest)
	devID, devToken := enrollDevice(t, h, pwa, []string{vaultKeyID}, "Zm9v")

	c := h.webClient()
	challengeID, nonce := ensureTokenKeyChallenge(t, h, c, devToken)
	resp, body := postTokenRegister(t, h, c, devToken,
		tokenRegisterBody(t, key, challengeID, nonce, "token", ""))
	if resp.StatusCode != http.StatusConflict || body["error"] != "key already exists as a vault key" {
		t.Fatalf("vault collision: %d %v", resp.StatusCode, body)
	}
	got, err := store.GetKeyByFingerprint(context.Background(), h.server.db, key.fpr)
	if err != nil {
		t.Fatal(err)
	}
	if got.Signer == protocol.SignerToken || got.Label != "vault" {
		t.Fatalf("vault key must keep its kind: %+v", got)
	}
	dev, err := store.GetDevice(context.Background(), h.server.db, devID)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range dev.KeyIDs {
		if id == keyID {
			t.Fatalf("failed registration must not add keyId to device: %v", dev.KeyIDs)
		}
	}
}

func TestTokenKeyReregisterIsIdempotent(t *testing.T) {
	env := newTokenKeyEnv(t)
	first := env.register(t, "first")
	second := env.register(t, "second")
	keyID := protocol.KeyIDFromFingerprint(env.key.fpr)
	if first.KeyID != keyID || second.KeyID != keyID {
		t.Fatalf("keyIds: %+v %+v", first, second)
	}
	got, err := store.GetKeyByFingerprint(context.Background(), env.h.server.db, env.key.fpr)
	if err != nil {
		t.Fatal(err)
	}
	if got.Signer != protocol.SignerToken || got.Label != "second" {
		t.Fatalf("stored key: %+v", got)
	}
	dev, err := store.GetDevice(context.Background(), env.h.server.db, env.devID)
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, id := range dev.KeyIDs {
		if id == keyID {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("device keyIds must not contain duplicates: %v", dev.KeyIDs)
	}
}

func TestTokenKeyCreateRequestModes(t *testing.T) {
	env := newTokenKeyEnv(t)
	env.register(t, "card")
	c := env.h.mtlsClient(t)

	resp, raw := postJSON(t, c, env.h.clientURL("/api/v1/requests"), protocol.CreateSignRequest{
		Purpose: "makepkg", Description: "digest", KeyFingerprint: env.key.fpr,
		Mode:       protocol.SignModeDigest,
		DigestB64:  base64.StdEncoding.EncodeToString(make([]byte, 32)),
		SigMetaB64: base64.StdEncoding.EncodeToString([]byte{4, 0, 22, 8, 0, 0}),
	})
	var errBody map[string]any
	_ = json.Unmarshal(raw, &errBody)
	if resp.StatusCode != http.StatusBadRequest || errBody["error"] != "token keys require data mode" {
		t.Fatalf("digest create: %d %s", resp.StatusCode, raw)
	}

	data := []byte("hello token")
	resp, raw = postJSON(t, c, env.h.clientURL("/api/v1/requests"), protocol.CreateSignRequest{
		Purpose: "git-commit", Description: "data", KeyFingerprint: env.key.fpr,
		Mode: protocol.SignModeData, DataB64: base64.StdEncoding.EncodeToString(data),
		// data モードでは digest 系は無視される。
		DigestB64: "not-base64", SigMetaB64: "ignored",
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("data create: %d %s", resp.StatusCode, raw)
	}
	var created protocol.CreateSignRequestResponse
	if err := json.Unmarshal(raw, &created); err != nil {
		t.Fatal(err)
	}
	if created.Mode != protocol.SignModeData {
		t.Fatalf("mode = %q", created.Mode)
	}
	row, err := store.GetRequest(context.Background(), env.h.server.db, created.ID)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	if row.DataSHA256 != hex.EncodeToString(sum[:]) || row.DataSize != len(data) {
		t.Fatalf("data hash/size not recomputed: %+v", row)
	}
	if row.DigestB64 != "" || row.SigMetaB64 != "" {
		t.Fatalf("digest fields must be ignored for token keys: %+v", row)
	}
}

func TestTokenKeyNotificationsSkipPushAndDiscordButSendFCM(t *testing.T) {
	env := newTokenKeyEnv(t)
	env.register(t, "card")
	seedSubscription(t, env.h)
	// 購読 credential の可視範囲に token 鍵を入れておく。notifyPush が誤って
	// 呼ばれれば sendPush フックまで到達するので、抑止の確認が空振りしない。
	keyID := protocol.KeyIDFromFingerprint(env.key.fpr)
	if err := store.AttachEnvelope(context.Background(), env.h.server.db, protocol.Envelope{
		CredentialID: "cred-a", KeyID: keyID,
		HKDFSaltB64: "AA", IVB64: "BB", CiphertextB64: "CC",
	}); err != nil {
		t.Fatal(err)
	}
	visible, err := store.KeyIDsForCredential(context.Background(), env.h.server.db, "cred-a")
	if err != nil || !visible[keyID] {
		t.Fatalf("push subscription credential must see token key: %v %v", visible, err)
	}
	env.h.server.cfg.DiscordWebhook = "https://discord.example/webhook"

	pushCalls := make(chan string, 4)
	withSendPush(t, func(_ context.Context, _ []byte, sub *webpush.Subscription, _ *webpush.Options) (int, error) {
		select {
		case pushCalls <- sub.Endpoint:
		default:
		}
		return http.StatusCreated, nil
	})
	discordCalls := make(chan string, 4)
	origDiscord := sendDiscord
	sendDiscord = func(_ context.Context, _ string, payload []byte) (int, error) {
		select {
		case discordCalls <- string(payload):
		default:
		}
		return http.StatusNoContent, nil
	}
	t.Cleanup(func() { sendDiscord = origDiscord })

	sender := loadTestFcmSender(t)
	tokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"access_token":"ya29.test","expires_in":3600}`)
	}))
	defer tokenSrv.Close()
	fcmSent := make(chan string, 4)
	sendSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		fcmSent <- string(raw)
		_, _ = io.WriteString(w, `{"name":"projects/test-project/messages/1"}`)
	}))
	defer sendSrv.Close()
	sender.tokenURL = tokenSrv.URL
	sender.sendURL = sendSrv.URL + "/v1/projects/test-project/messages:send"
	env.h.server.fcm = sender
	if err := store.UpsertFcmToken(context.Background(), env.h.server.db, store.FcmToken{
		Token: "tok-device", CredentialID: protocol.DevicePrincipalPrefix + env.devID, Label: "pixel",
	}); err != nil {
		t.Fatal(err)
	}

	resp, raw := postJSON(t, env.h.mtlsClient(t), env.h.clientURL("/api/v1/requests"), protocol.CreateSignRequest{
		Purpose: "git-commit", Description: "notify", KeyFingerprint: env.key.fpr,
		DataB64: base64.StdEncoding.EncodeToString([]byte("hello")),
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create: %d %s", resp.StatusCode, raw)
	}

	select {
	case body := <-fcmSent:
		if !strings.Contains(body, `"token":"tok-device"`) || !strings.Contains(body, `"purpose":"git-commit"`) {
			t.Fatalf("FCM payload = %s", body)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("FCM notification was not sent to the target device")
	}
	select {
	case ep := <-pushCalls:
		t.Fatalf("token key request must not send Web Push: %s", ep)
	case payload := <-discordCalls:
		t.Fatalf("token key request must not send Discord: %s", payload)
	case <-time.After(300 * time.Millisecond):
	}
}

func TestTokenKeySignFlow(t *testing.T) {
	env := newTokenKeyEnv(t)
	env.register(t, "card")
	h := env.h
	data := []byte("hello token")
	resp, raw := postJSON(t, h.mtlsClient(t), h.clientURL("/api/v1/requests"), protocol.CreateSignRequest{
		Purpose: "git-commit", Description: "sign me", KeyFingerprint: env.key.fpr,
		DataB64: base64.StdEncoding.EncodeToString(data),
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create: %d %s", resp.StatusCode, raw)
	}
	var created protocol.CreateSignRequestResponse
	if err := json.Unmarshal(raw, &created); err != nil {
		t.Fatal(err)
	}
	c := h.webClient()
	signURL := h.webURL("/api/v1/requests/" + created.ID + "/sign")
	validSig := env.key.signDetached(t, data)

	mustPending := func() {
		t.Helper()
		row, err := store.GetRequest(context.Background(), h.server.db, created.ID)
		if err != nil {
			t.Fatal(err)
		}
		if row.Status != "pending" || row.SignatureArmored != "" {
			t.Fatalf("failed sign must leave request pending: %+v", row)
		}
	}

	// signatureB64 は token 鍵では受け付けない。
	resp, body := pwaPost(t, c, signURL, map[string]any{
		"signatureB64":     base64.StdEncoding.EncodeToString(make([]byte, 64)),
		"signatureArmored": validSig,
	}, map[string]string{"Authorization": "Bearer " + env.devToken})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("signatureB64 sign: %d %v", resp.StatusCode, body)
	}
	mustPending()

	// 不正な armored 署名は 400 で pending のまま。
	garbage := "-----BEGIN PGP SIGNATURE-----\n" + strings.Repeat("A", 80) + "\n-----END PGP SIGNATURE-----"
	resp, body = pwaPost(t, c, signURL, map[string]any{
		"signatureArmored": garbage,
	}, map[string]string{"Authorization": "Bearer " + env.devToken})
	if resp.StatusCode != http.StatusBadRequest || body["error"] != "signature does not verify" {
		t.Fatalf("garbage sign: %d %v", resp.StatusCode, body)
	}
	mustPending()

	// 正しい署名で signed になり、poll で signatureArmored が返る。
	resp, body = pwaPost(t, c, signURL, map[string]any{
		"signatureArmored": validSig,
	}, map[string]string{"Authorization": "Bearer " + env.devToken})
	if resp.StatusCode != http.StatusOK || body["ok"] != true {
		t.Fatalf("valid sign: %d %v", resp.StatusCode, body)
	}
	row, err := store.GetRequest(context.Background(), h.server.db, created.ID)
	if err != nil {
		t.Fatal(err)
	}
	if row.Status != "signed" || row.SignatureArmored != validSig || row.SignatureB64 != "" {
		t.Fatalf("signed request: %+v", row)
	}
	pollResp, err := h.mtlsClient(t).Get(h.clientURL("/api/v1/requests/" + created.ID))
	if err != nil {
		t.Fatal(err)
	}
	defer pollResp.Body.Close()
	var result protocol.SignResult
	if err := json.NewDecoder(pollResp.Body).Decode(&result); err != nil {
		t.Fatal(err)
	}
	if result.Status != "signed" || result.SignatureArmored != validSig {
		t.Fatalf("poll result: %+v", result)
	}
}

func TestTokenKeySignRejectsDigestMode(t *testing.T) {
	env := newTokenKeyEnv(t)
	env.register(t, "card")
	h := env.h
	row, err := store.CreateRequest(context.Background(), h.server.db, store.NewRequestInput{
		Purpose: "makepkg", Description: "digest", ClientName: "test-client",
		KeyFingerprint: env.key.fpr, Mode: protocol.SignModeDigest,
		DigestB64:  base64.StdEncoding.EncodeToString(make([]byte, 32)),
		SigMetaB64: base64.StdEncoding.EncodeToString([]byte{4, 0, 22, 8, 0, 0}),
	}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	resp, body := pwaPost(t, h.webClient(), h.webURL("/api/v1/requests/"+row.ID+"/sign"),
		map[string]any{"signatureB64": base64.StdEncoding.EncodeToString(make([]byte, 64))},
		map[string]string{"Authorization": "Bearer " + env.devToken})
	if resp.StatusCode != http.StatusConflict || body["error"] != "token keys require data mode" {
		t.Fatalf("digest sign: %d %v", resp.StatusCode, body)
	}
	got, err := store.GetRequest(context.Background(), h.server.db, row.ID)
	if err != nil || got.Status != "pending" {
		t.Fatalf("request must stay pending: %+v %v", got, err)
	}
}

func TestSealKeyRejectsTokenKeyFingerprint(t *testing.T) {
	env := newTokenKeyEnv(t)
	env.register(t, "card")
	h := env.h
	keyID := protocol.KeyIDFromFingerprint(env.key.fpr)
	proof := env.key.proof(t, "cred-a", keyID, "AA", "BB", "CC")
	resp, body := pwaPost(t, env.pwa, h.webURL("/api/v1/keys"), map[string]any{
		"credentialId":     "cred-a",
		"fingerprint":      env.key.fpr,
		"label":            "card",
		"publicKeyArmored": env.key.publicArmored,
		"hkdfSaltB64":      "AA",
		"ivB64":            "BB",
		"ciphertextB64":    "CC",
		"proof":            proof,
	}, nil)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("seal token key: %d %v", resp.StatusCode, body)
	}
	got, err := store.GetKeyByFingerprint(context.Background(), h.server.db, env.key.fpr)
	if err != nil {
		t.Fatal(err)
	}
	if got.Signer != protocol.SignerToken {
		t.Fatalf("token key signer changed: %+v", got)
	}
	envs, err := storeEnvelopesFor(t, h, "cred-a")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range envs {
		if e.KeyID == keyID {
			t.Fatalf("token key must not get a vault envelope: %+v", e)
		}
	}
}
