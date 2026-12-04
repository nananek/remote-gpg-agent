package server

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAssetLinksServesAppAssociation(t *testing.T) {
	h := newTestServer(t)
	h.cfg.AndroidPackage = "work.chromoly.rga"
	h.cfg.AndroidCertSHA256 = "1E:92:FA:06:D1:9E:D6:B6:7E:EE:68:73:39:B9:79:D8:EF:87:E5:37:54:9C:23:B8:0E:F6:2B:13:D4:44:0F:B4"

	resp, err := h.webClient().Get(h.webURL("/.well-known/assetlinks.json"))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if ct := resp.Header.Get("content-type"); !strings.Contains(ct, "application/json") {
		t.Fatalf("content-type = %q", ct)
	}
	var body []map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	if len(body) != 1 {
		t.Fatalf("len(body) = %d", len(body))
	}
	target, _ := body[0]["target"].(map[string]any)
	if target["package_name"] != "work.chromoly.rga" {
		t.Fatalf("package_name = %v", target["package_name"])
	}
	fprs, _ := target["sha256_cert_fingerprints"].([]any)
	if len(fprs) != 1 || fprs[0] != h.cfg.AndroidCertSHA256 {
		t.Fatalf("fingerprints = %v", fprs)
	}
	rel, _ := body[0]["relation"].([]any)
	if len(rel) != 2 {
		t.Fatalf("relation = %v (Credential Manager needs use_as_webauthn_asset)", rel)
	}
}

func TestAssetLinksIs404WhenNotConfigured(t *testing.T) {
	h := newTestServer(t)
	resp, err := h.webClient().Get(h.webURL("/.well-known/assetlinks.json"))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", resp.StatusCode)
	}
}

func TestFcmTokenRegistrationRequiresSession(t *testing.T) {
	h := newTestServer(t)
	resp, err := h.webClient().Post(h.webURL("/api/v1/push/fcm"), "application/json",
		strings.NewReader(`{"token":"abc","label":"pixel"}`))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", resp.StatusCode)
	}
}

// loadTestFcmSender は一時的なサービスアカウント JSON から sender を作る。
func loadTestFcmSender(t *testing.T) *fcmSender {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	acct := map[string]string{
		"type":         "service_account",
		"project_id":   "test-project",
		"client_email": "test@test-project.iam.gserviceaccount.com",
		"private_key":  string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})),
	}
	raw, _ := json.Marshal(acct)
	path := filepath.Join(t.TempDir(), "fcm.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	sender, err := loadFcmSender(path)
	if err != nil {
		t.Fatal(err)
	}
	return sender
}

func TestFcmSenderSendsHttpV1Message(t *testing.T) {
	sender := loadTestFcmSender(t)

	var gotAuth, gotPath, gotBody string
	tokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.Form.Get("grant_type") != "urn:ietf:params:oauth:grant-type:jwt-bearer" {
			t.Errorf("grant_type = %q", r.Form.Get("grant_type"))
		}
		if strings.Count(r.Form.Get("assertion"), ".") != 2 {
			t.Errorf("assertion is not a JWT: %q", r.Form.Get("assertion"))
		}
		_, _ = io.WriteString(w, `{"access_token":"ya29.test","expires_in":3600}`)
	}))
	defer tokenSrv.Close()

	sendSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("authorization")
		gotPath = r.URL.Path
		b, _ := io.ReadAll(r.Body)
		gotBody = string(b)
		_, _ = io.WriteString(w, `{"name":"projects/test-project/messages/1"}`)
	}))
	defer sendSrv.Close()

	sender.tokenURL = tokenSrv.URL
	sender.sendURL = sendSrv.URL + "/v1/projects/test-project/messages:send"

	code, err := sender.send(t.Context(), "device-token", map[string]string{"purpose": "git commit"})
	if err != nil {
		t.Fatal(err)
	}
	if code != http.StatusOK {
		t.Fatalf("status = %d", code)
	}
	if gotAuth != "Bearer ya29.test" {
		t.Fatalf("authorization = %q", gotAuth)
	}
	if gotPath != "/v1/projects/test-project/messages:send" {
		t.Fatalf("path = %q", gotPath)
	}
	var msg struct {
		Message struct {
			Token string            `json:"token"`
			Data  map[string]string `json:"data"`
		} `json:"message"`
	}
	if err := json.Unmarshal([]byte(gotBody), &msg); err != nil {
		t.Fatal(err)
	}
	if msg.Message.Token != "device-token" {
		t.Fatalf("token = %q", msg.Message.Token)
	}
	if msg.Message.Data["purpose"] != "git commit" {
		t.Fatalf("data = %v", msg.Message.Data)
	}
	if strings.Contains(gotBody, "digest") || strings.Contains(gotBody, "description") {
		t.Fatalf("notification payload must not carry the request body: %s", gotBody)
	}
}
