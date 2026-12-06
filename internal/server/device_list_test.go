package server

import (
	"net/http"
	"testing"
	"time"

	"github.com/nananek/remote-gpg-agent/internal/protocol"
	"github.com/nananek/remote-gpg-agent/internal/store"
)

func TestDeviceListShowsEnrolledDeviceAndDeleteRemovesIt(t *testing.T) {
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

	resp, body := pwaGet(t, c, h.webURL("/api/v1/devices"))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("list status = %d", resp.StatusCode)
	}
	list, _ := body["devices"].([]any)
	if len(list) != 1 {
		t.Fatalf("devices = %v", body["devices"])
	}
	first, _ := list[0].(map[string]any)
	if first["deviceId"] != id || first["pending"] != true {
		t.Fatalf("device entry = %v", first)
	}

	req, _ := http.NewRequest(http.MethodDelete, h.webURL("/api/v1/device/"+id), http.NoBody)
	dresp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer dresp.Body.Close()
	if dresp.StatusCode != http.StatusOK {
		t.Fatalf("delete status = %d", dresp.StatusCode)
	}
	_, body = pwaGet(t, c, h.webURL("/api/v1/devices"))
	if list, _ := body["devices"].([]any); len(list) != 0 {
		t.Fatalf("devices after delete = %v", body["devices"])
	}
}

// アプリが取りに来ないまま期限が切れた登録は、トークンを誰も持っていないので消す。
func TestUnclaimedDevicesArePruned(t *testing.T) {
	h := newTestServer(t)
	seedKey(t, h)
	sid, err := createSessionFor(t, h, "cred-a")
	if err != nil {
		t.Fatal(err)
	}
	c := h.pwaClient(t)
	setCookie(t, c, h, sid)

	if err := store.PutDevice(t.Context(), h.server.db, store.Device{
		DeviceID:      "stale-one",
		TokenHash:     "deadbeef",
		Label:         "pixel",
		KeyIDs:        []string{protocol.KeyIDFromFingerprint(fprForTest)},
		BlobB64:       "Zm9v",
		BlobExpiresAt: time.Now().Add(-time.Minute),
		CreatedAt:     time.Now().Add(-time.Hour),
	}); err != nil {
		t.Fatal(err)
	}

	resp, body := pwaGet(t, c, h.webURL("/api/v1/devices"))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("list status = %d", resp.StatusCode)
	}
	if list, _ := body["devices"].([]any); len(list) != 0 {
		t.Fatalf("stale device was not pruned: %v", body["devices"])
	}
	if _, err := store.GetDevice(t.Context(), h.server.db, "stale-one"); err == nil {
		t.Fatal("stale device row still exists")
	}
}

// 取りに来た（= アプリが保持している）登録は掃除の対象にしない。
func TestClaimedDevicesSurvive(t *testing.T) {
	h := newTestServer(t)
	seedKey(t, h)
	sid, err := createSessionFor(t, h, "cred-a")
	if err != nil {
		t.Fatal(err)
	}
	c := h.pwaClient(t)
	setCookie(t, c, h, sid)
	keyID := protocol.KeyIDFromFingerprint(fprForTest)
	id, _, fetchToken := enrollDeviceFull(t, h, c, []string{keyID}, "Zm9v")

	resp, _ := getWithToken(t, c, h.webURL("/api/v1/device/"+id+"/blob"), fetchToken)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("blob status = %d", resp.StatusCode)
	}
	// ブロブは消えているが、デバイスは残る（アプリがトークンを持っている）。
	_, body := pwaGet(t, c, h.webURL("/api/v1/devices"))
	list, _ := body["devices"].([]any)
	if len(list) != 1 {
		t.Fatalf("claimed device disappeared: %v", body["devices"])
	}
	if first, _ := list[0].(map[string]any); first["pending"] != false {
		t.Fatalf("claimed device still pending: %v", first)
	}
}
