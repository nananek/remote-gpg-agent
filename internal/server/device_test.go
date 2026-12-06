package server

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/nananek/remote-gpg-agent/internal/protocol"
	"github.com/nananek/remote-gpg-agent/internal/store"
)

func getWithToken(t *testing.T, c *http.Client, url, token string) (*http.Response, map[string]any) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, url, http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	out := map[string]any{}
	raw, _ := io.ReadAll(resp.Body)
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &out)
	}
	return resp, out
}

// enrollDevice は PWA のセッションでデバイスを登録し、承認 API 用のトークンを返す。
func enrollDevice(t *testing.T, h *testStack, c *http.Client, keyIDs []string, blob string) (string, string) {
	t.Helper()
	id, token, _ := enrollDeviceFull(t, h, c, keyIDs, blob)
	return id, token
}

// enrollDeviceFull は承認 API 用トークンと、ブロブ取得用の短命 fetchToken を返す。
func enrollDeviceFull(t *testing.T, h *testStack, c *http.Client, keyIDs []string, blob string) (string, string, string) {
	t.Helper()
	token, err := randomB64(protocol.DeviceTokenBytes)
	if err != nil {
		t.Fatal(err)
	}
	resp, body := pwaPost(t, c, h.webURL("/api/v1/device/enroll"), map[string]any{
		"label":   "pixel",
		"blobB64": blob,
		"keyIds":  keyIDs,
		"token":   token,
	}, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("enroll status = %d (%v)", resp.StatusCode, body)
	}
	id, _ := body["deviceId"].(string)
	fetchToken, _ := body["fetchToken"].(string)
	if id == "" || fetchToken == "" {
		t.Fatalf("enroll response is missing id or fetchToken: %v", body)
	}
	return id, token, fetchToken
}

func TestDeviceEnrollIssuesTokenAndHandsTheBlobOnce(t *testing.T) {
	h := newTestServer(t)
	seedKey(t, h)
	sid, err := createSessionFor(t, h, "cred-a")
	if err != nil {
		t.Fatal(err)
	}
	c := h.pwaClient(t)
	setCookie(t, c, h, sid)

	keyID := protocol.KeyIDFromFingerprint(fprForTest)
	blob := base64.StdEncoding.EncodeToString([]byte("sealed-keys"))
	id, token, fetchToken := enrollDeviceFull(t, h, c, []string{keyID}, blob)

	resp, body := getWithToken(t, c, h.webURL("/api/v1/device/"+id+"/blob"), fetchToken)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("blob status = %d (%v)", resp.StatusCode, body)
	}
	if body["blobB64"] != blob {
		t.Fatalf("blob = %v", body["blobB64"])
	}

	// fetchToken は 1 回で消える（2 回目は認証として通らない）。
	resp, _ = getWithToken(t, c, h.webURL("/api/v1/device/"+id+"/blob"), fetchToken)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("second fetch status = %d, want 401", resp.StatusCode)
	}

	// 承認 API のトークンではブロブを取りに行けない。
	resp, _ = getWithToken(t, c, h.webURL("/api/v1/device/"+id+"/blob"), token)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("api token blob status = %d, want 401", resp.StatusCode)
	}
}

func TestDeviceBlobNeedsItsOwnToken(t *testing.T) {
	h := newTestServer(t)
	seedKey(t, h)
	sid, err := createSessionFor(t, h, "cred-a")
	if err != nil {
		t.Fatal(err)
	}
	c := h.pwaClient(t)
	setCookie(t, c, h, sid)

	keyID := protocol.KeyIDFromFingerprint(fprForTest)
	idA, _, _ := enrollDeviceFull(t, h, c, []string{keyID}, "Zm9v")
	_, _, fetchB := enrollDeviceFull(t, h, c, []string{keyID}, "YmFy")

	resp, _ := getWithToken(t, c, h.webURL("/api/v1/device/"+idA+"/blob"), fetchB)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("cross-device blob status = %d, want 401", resp.StatusCode)
	}
}

func TestDeviceEnrollRequiresSession(t *testing.T) {
	h := newTestServer(t)
	seedKey(t, h)
	c := h.pwaClient(t)
	resp, _ := pwaPost(t, c, h.webURL("/api/v1/device/enroll"), map[string]any{
		"blobB64": "Zm9v",
		"keyIds":  []string{protocol.KeyIDFromFingerprint(fprForTest)},
	}, nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", resp.StatusCode)
	}
}

func TestDeviceTokenSignsAndSeesOnlyItsKeys(t *testing.T) {
	h := newTestServer(t)
	seedKey(t, h)
	sid, err := createSessionFor(t, h, "cred-a")
	if err != nil {
		t.Fatal(err)
	}
	c := h.pwaClient(t)
	setCookie(t, c, h, sid)

	keyID := protocol.KeyIDFromFingerprint(fprForTest)
	_, token := enrollDevice(t, h, c, []string{keyID}, "Zm9v")

	// digest モードの要求を 1 件積む。
	digest := make([]byte, 32)
	row, err := store.CreateRequest(t.Context(), h.server.db, store.NewRequestInput{
		Purpose: "git-commit", Description: "repos/foo", ClientName: "test-client",
		KeyFingerprint: fprForTest, Mode: protocol.SignModeDigest,
		DigestB64:  base64.StdEncoding.EncodeToString(digest),
		SigMetaB64: base64.StdEncoding.EncodeToString([]byte("meta")),
	}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	// 端末が見てはいけない鍵（別 fingerprint）の要求も積む。
	if _, err := store.CreateRequest(t.Context(), h.server.db, store.NewRequestInput{
		Purpose: "git-commit", Description: "other", ClientName: "test-client",
		KeyFingerprint: "FEDCBA9876543210FEDCBA9876543210FEDCBA98",
		Mode:           protocol.SignModeDigest, DigestB64: base64.StdEncoding.EncodeToString(digest),
		SigMetaB64: base64.StdEncoding.EncodeToString([]byte("meta")),
	}, time.Minute); err != nil {
		t.Fatal(err)
	}

	resp, body := getWithToken(t, c, h.webURL("/api/v1/requests"), token)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("pending status = %d", resp.StatusCode)
	}
	list, _ := body["requests"].([]any)
	if len(list) != 1 {
		t.Fatalf("device sees %d requests, want 1", len(list))
	}

	sig := make([]byte, 64)
	payload, _ := json.Marshal(map[string]any{"signatureB64": base64.StdEncoding.EncodeToString(sig)})
	req, _ := http.NewRequest(http.MethodPost, h.webURL("/api/v1/requests/"+row.ID+"/sign"), strings.NewReader(string(payload)))
	req.Header.Set("content-type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	sresp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer sresp.Body.Close()
	if sresp.StatusCode != http.StatusOK {
		t.Fatalf("sign status = %d", sresp.StatusCode)
	}
	got, err := store.GetRequest(t.Context(), h.server.db, row.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != "signed" {
		t.Fatalf("status after device sign = %s", got.Status)
	}
}

func TestDeviceFcmTokenRegistersWithBearer(t *testing.T) {
	h := newTestServer(t)
	seedKey(t, h)
	sid, err := createSessionFor(t, h, "cred-a")
	if err != nil {
		t.Fatal(err)
	}
	c := h.pwaClient(t)
	setCookie(t, c, h, sid)
	keyID := protocol.KeyIDFromFingerprint(fprForTest)
	id, token := enrollDevice(t, h, c, []string{keyID}, "Zm9v")

	if h.server.fcm == nil {
		h.server.fcm = loadTestFcmSender(t)
	}
	req, _ := http.NewRequest(http.MethodPost, h.webURL("/api/v1/push/fcm"),
		strings.NewReader(`{"token":"fcm-token","label":"pixel"}`))
	req.Header.Set("content-type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("fcm register status = %d", resp.StatusCode)
	}
	tokens, err := store.ListFcmTokens(t.Context(), h.server.db)
	if err != nil {
		t.Fatal(err)
	}
	if len(tokens) != 1 || tokens[0].CredentialID != protocol.DevicePrincipalPrefix+id {
		t.Fatalf("stored tokens = %+v", tokens)
	}
}
