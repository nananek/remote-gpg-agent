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

// 解決した要求は端末の通知を下げる。FCM には取り消し API が無いので、
// op=cancel のデータメッセージを同じ端末へ送る。
func TestResolvedRequestCancelsTheNotification(t *testing.T) {
	h := newTestServer(t)
	seedKey(t, h)
	sid, err := createSessionFor(t, h, "cred-a")
	if err != nil {
		t.Fatal(err)
	}
	c := h.pwaClient(t)
	setCookie(t, c, h, sid)
	keyID := protocol.KeyIDFromFingerprint(fprForTest)
	id, _ := enrollDevice(t, h, c, []string{keyID}, "Zm9v")
	if err := store.UpsertFcmToken(t.Context(), h.server.db, store.FcmToken{
		Token: "tok", CredentialID: "device:" + id, Label: "pixel",
	}); err != nil {
		t.Fatal(err)
	}

	sender := loadTestFcmSender(t)
	tokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"access_token":"ya29.test","expires_in":3600}`)
	}))
	defer tokenSrv.Close()
	sent := make(chan string, 4)
	sendSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		sent <- string(raw)
		_, _ = io.WriteString(w, `{"name":"projects/test-project/messages/1"}`)
	}))
	defer sendSrv.Close()
	sender.tokenURL = tokenSrv.URL
	sender.sendURL = sendSrv.URL + "/v1/projects/test-project/messages:send"
	h.server.fcm = sender

	h.server.notifyFCMCancel(&store.Request{
		ID: "req-1", KeyFingerprint: fprForTest,
	})
	body := <-sent
	if !strings.Contains(body, `"op":"cancel"`) || !strings.Contains(body, "req-1") {
		t.Fatalf("unexpected cancel payload: %s", body)
	}
	if strings.Contains(body, "purpose") {
		t.Fatalf("cancel message should not carry the purpose: %s", body)
	}
}
