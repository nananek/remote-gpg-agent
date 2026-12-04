package server

import (
	"net/http"
	"strings"
	"testing"

	"github.com/nananek/remote-gpg-agent/internal/protocol"
)

// 承認者が「誰が頼んだか」を見られるように、クライアントの申告を通す。
// 長すぎる値は切る（承認画面が壊れないように）。
func TestCreateRequestCarriesClientOrigin(t *testing.T) {
	h := newTestServer(t)
	c := h.mtlsClient(t)

	resp, body := postJSON(t, c, h.clientURL("/api/v1/requests"), protocol.CreateSignRequest{
		Purpose: "git-commit", Description: "repos/foo",
		KeyFingerprint: fprForTest, TextMode: true, DataB64: "aGVsbG8=",
		ClientProcess: "git", ClientUser: "kts_sz", ClientArgv: strings.Repeat("x", 400),
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("status=%d body=%s", resp.StatusCode, body)
	}

	pending, err := checkPending(h)
	if err != nil {
		t.Fatal(err)
	}
	if len(pending) != 1 {
		t.Fatalf("pending = %+v", pending)
	}
	got := pending[0]
	if got.ClientProcess != "git" || got.ClientUser != "kts_sz" {
		t.Fatalf("origin missing: %+v", got)
	}
	if len(got.ClientArgv) > 200 {
		t.Fatalf("argv was not truncated: %d bytes", len(got.ClientArgv))
	}
}
