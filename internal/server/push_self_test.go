package server

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/nananek/remote-gpg-agent/internal/protocol"
	"github.com/nananek/remote-gpg-agent/internal/store"
)

// アプリの通知設定から叩く経路。登録が無ければその旨を返し、FCM が未設定なら
// 503 を返す（どちらも「押しても何も起きない」にしないため）。
func TestPushSelfTestReportsRegistration(t *testing.T) {
	h := newTestServer(t)
	seedKey(t, h)
	sid, err := createSessionFor(t, h, "cred-a")
	if err != nil {
		t.Fatal(err)
	}
	c := h.pwaClient(t)
	setCookie(t, c, h, sid)

	post := func(bearer string) int {
		t.Helper()
		req, _ := http.NewRequest(http.MethodPost, h.webURL("/api/v1/push/self"), http.NoBody)
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		_, _ = io.Copy(io.Discard, resp.Body)
		return resp.StatusCode
	}

	if code := post(""); code != http.StatusServiceUnavailable {
		t.Fatalf("without FCM credentials, status = %d, want 503", code)
	}

	sender := loadTestFcmSender(t)
	tokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"access_token":"ya29.test","expires_in":3600}`)
	}))
	defer tokenSrv.Close()
	var body string
	sendSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		body = string(raw)
		_, _ = io.WriteString(w, `{"name":"projects/test-project/messages/1"}`)
	}))
	defer sendSrv.Close()
	sender.tokenURL = tokenSrv.URL
	sender.sendURL = sendSrv.URL + "/v1/projects/test-project/messages:send"
	h.server.fcm = sender

	if code := post(""); code != http.StatusConflict {
		t.Fatalf("with no token registered, status = %d, want 409", code)
	}

	keyID := protocol.KeyIDFromFingerprint(fprForTest)
	id, token := enrollDevice(t, h, c, []string{keyID}, "Zm9v")
	if err := store.UpsertFcmToken(t.Context(), h.server.db, store.FcmToken{
		Token: "tok", CredentialID: "device:" + id, Label: "pixel",
	}); err != nil {
		t.Fatal(err)
	}

	// アプリと同じ経路（デバイストークンの Bearer）で自分宛てに送る。
	if code := post(token); code != http.StatusOK {
		t.Fatalf("status = %d, want 200", code)
	}
	if !strings.Contains(body, `"tok"`) || !strings.Contains(body, "テスト通知") {
		t.Fatalf("unexpected fcm body: %s", body)
	}
}
