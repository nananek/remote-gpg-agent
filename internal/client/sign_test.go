package client

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"

	rgaproto "github.com/nananek/remote-gpg-agent/internal/protocol"
)

// fakeTransport は決められた順に応答を返す。
type fakeTransport struct {
	posts         int
	gets          int
	statuses      []string
	keys          []rgaproto.KeyMeta
	keyErr        error
	signer        string
	armoredSig    string
	hasArmoredSig bool
	sigB64        string
	lastCreate    *rgaproto.CreateSignRequest
}

func (f *fakeTransport) Do(method, path string, body any, out any) error {
	switch method {
	case "POST":
		if path == "/api/v1/requests" {
			f.posts++
			if req, ok := body.(rgaproto.CreateSignRequest); ok {
				f.lastCreate = &req
			}
			*(out.(*rgaproto.CreateSignRequestResponse)) = rgaproto.CreateSignRequestResponse{
				ID: "req-1234567890", ExpiresAt: time.Now().Add(time.Minute).Format(time.RFC3339),
			}
		}
		return nil
	case "GET":
		if path == "/api/v1/keys" {
			*(out.(*struct {
				Keys []rgaproto.KeyMeta `json:"keys"`
			})) = struct {
				Keys []rgaproto.KeyMeta `json:"keys"`
			}{Keys: f.keys}
			return nil
		}
		if strings.HasPrefix(path, "/api/v1/keys/") {
			if f.keyErr != nil {
				return f.keyErr
			}
			*(out.(*keyInfo)) = keyInfo{
				Fingerprint: strings.TrimPrefix(path, "/api/v1/keys/"),
				Signer:      f.signer,
			}
			return nil
		}
		f.gets++
		status := f.statuses[0]
		if len(f.statuses) > 1 {
			f.statuses = f.statuses[1:]
		}
		res := &rgaproto.SignResult{Status: status}
		switch status {
		case "signed":
			res.SignatureArmored = "-----BEGIN PGP SIGNATURE-----\nX\n-----END PGP SIGNATURE-----"
			if f.hasArmoredSig {
				res.SignatureArmored = f.armoredSig
			}
			res.SignatureB64 = f.sigB64
		case "denied":
			res.DeniedReason = "not me"
		}
		*(out.(*rgaproto.SignResult)) = *res
		return nil
	}
	return errors.New("unexpected method " + method)
}

func TestRequestSignatureReturnsWhenSigned(t *testing.T) {
	ft := &fakeTransport{statuses: []string{"pending", "pending", "signed"}}
	sig, err := RequestSignature(context.Background(), ft, SignInput{
		Purpose: "git-commit", Description: "x", Fingerprint: "0123456789ABCDEF0123456789ABCDEF01234567", Data: []byte("hello"), Timeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	if sig == "" || ft.gets != 3 || ft.posts != 1 {
		t.Fatalf("sig=%q gets=%d posts=%d", sig, ft.gets, ft.posts)
	}
}

func TestRequestSignatureReportsDenied(t *testing.T) {
	ft := &fakeTransport{statuses: []string{"denied"}}
	_, err := RequestSignature(context.Background(), ft, SignInput{
		Purpose: "x", Description: "x", Fingerprint: "0123456789ABCDEF0123456789ABCDEF01234567", Data: []byte("x"), Timeout: time.Second,
	})
	if err == nil || !contains(err.Error(), "拒否") {
		t.Fatalf("want denied error, got %v", err)
	}
}

func TestRequestSignatureReportsExpired(t *testing.T) {
	ft := &fakeTransport{statuses: []string{"expired"}}
	_, err := RequestSignature(context.Background(), ft, SignInput{
		Purpose: "x", Description: "x", Fingerprint: "0123456789ABCDEF0123456789ABCDEF01234567", Data: []byte("x"), Timeout: time.Second,
	})
	if err == nil || !contains(err.Error(), "期限切れ") {
		t.Fatalf("want expired error, got %v", err)
	}
}

func TestRequestSignatureTimesOut(t *testing.T) {
	ft := &fakeTransport{statuses: []string{"pending"}}
	_, err := RequestSignature(context.Background(), ft, SignInput{
		Purpose: "x", Description: "x", Fingerprint: "0123456789ABCDEF0123456789ABCDEF01234567", Data: []byte("x"), Timeout: 20 * time.Millisecond,
	})
	if err == nil || !contains(err.Error(), "タイムアウト") {
		t.Fatalf("want timeout error, got %v", err)
	}
}

func TestResolveFingerprint(t *testing.T) {
	fpr := "0123456789ABCDEF0123456789ABCDEF01234567"
	ft := &fakeTransport{keys: []rgaproto.KeyMeta{{KeyID: fpr[24:], Fingerprint: fpr, Label: "personal"}}}

	got, err := ResolveFingerprint(ft, fpr, "")
	if err != nil || got != fpr {
		t.Fatalf("full fingerprint: %q %v", got, err)
	}
	got, err = ResolveFingerprint(ft, "89ABCDEF01234567", "")
	if err != nil || got != fpr {
		t.Fatalf("short id: %q %v", got, err)
	}
	got, err = ResolveFingerprint(ft, fpr+"!", "")
	if err != nil || got != fpr {
		t.Fatalf("primary-key suffix: %q %v", got, err)
	}
	got, err = ResolveFingerprint(ft, "89ABCDEF01234567!", "")
	if err != nil || got != fpr {
		t.Fatalf("short id with primary-key suffix: %q %v", got, err)
	}
	got, err = ResolveFingerprint(ft, "", fpr)
	if err != nil || got != fpr {
		t.Fatalf("fallback: %q %v", got, err)
	}
	if _, err := ResolveFingerprint(ft, "DEADBEEF", ""); err == nil {
		t.Fatal("unknown id must fail")
	}
	if _, err := ResolveFingerprint(ft, "", ""); err == nil {
		t.Fatal("empty must fail")
	}
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

func TestRequestSignatureSendsOnlyDigestForLargeData(t *testing.T) {
	ft := &fakeTransport{statuses: []string{"pending", "signed"}}
	data := make([]byte, smallDataLimit+1)
	if _, err := RequestSignature(context.Background(), ft, SignInput{
		Purpose: "makepkg", Description: "x", Fingerprint: "0123456789ABCDEF0123456789ABCDEF01234567",
		Data: data, Timeout: time.Second,
	}); err != nil {
		t.Fatal(err)
	}
	if ft.lastCreate == nil || ft.lastCreate.DataB64 != "" {
		t.Fatalf("大きいデータを送ってはいけません: %+v", ft.lastCreate)
	}
	if ft.lastCreate.DigestB64 == "" || ft.lastCreate.SigMetaB64 == "" {
		t.Fatalf("digest と sigMeta が必要です: %+v", ft.lastCreate)
	}
}

func TestRequestSignatureSendsSmallDataForPwaVerification(t *testing.T) {
	ft := &fakeTransport{statuses: []string{"pending", "signed"}}
	if _, err := RequestSignature(context.Background(), ft, SignInput{
		Purpose: "git-commit", Description: "x", Fingerprint: "0123456789ABCDEF0123456789ABCDEF01234567",
		Data: []byte("hello"), Timeout: time.Second,
	}); err != nil {
		t.Fatal(err)
	}
	if ft.lastCreate == nil || ft.lastCreate.DataB64 == "" {
		t.Fatalf("小さいデータは PWA の検証用に同梱する: %+v", ft.lastCreate)
	}
}

func TestRequestSignatureTokenUsesDataMode(t *testing.T) {
	fpr := "0123456789ABCDEF0123456789ABCDEF01234567"
	tokenSig := "-----BEGIN PGP SIGNATURE-----\nTOKEN\n-----END PGP SIGNATURE-----\n"
	ft := &fakeTransport{
		statuses:      []string{"pending", "signed"},
		signer:        "token",
		armoredSig:    tokenSig,
		hasArmoredSig: true,
		sigB64:        base64.StdEncoding.EncodeToString(make([]byte, 64)),
	}
	data := []byte("hello token signer")
	sig, err := RequestSignature(context.Background(), ft, SignInput{
		Purpose:     "git-commit",
		Origin:      Origin{Process: "git", User: "alice", Argv: "git commit"},
		Description: "token test",
		Fingerprint: fpr,
		Data:        data,
		Timeout:     5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	if sig != tokenSig {
		t.Fatalf("token 署名はそのまま返すべきです: got %q", sig)
	}
	req := ft.lastCreate
	if req == nil {
		t.Fatal("CreateSignRequest が送られていません")
	}
	if req.Mode != rgaproto.SignModeData {
		t.Fatalf("Mode = %q, want %q", req.Mode, rgaproto.SignModeData)
	}
	if want := base64.StdEncoding.EncodeToString(data); req.DataB64 != want {
		t.Fatalf("DataB64 = %q, want %q", req.DataB64, want)
	}
	sum := sha256.Sum256(data)
	if req.DataSHA256 != hex.EncodeToString(sum[:]) {
		t.Fatalf("DataSHA256 = %q, want %q", req.DataSHA256, hex.EncodeToString(sum[:]))
	}
	if req.DataSize != len(data) {
		t.Fatalf("DataSize = %d, want %d", req.DataSize, len(data))
	}
	if req.DigestB64 != "" || req.SigMetaB64 != "" {
		t.Fatalf("token では digest/sigMeta を作らない: %+v", req)
	}
	if req.Preview != "token test" || req.Description != "token test" {
		t.Fatalf("Preview/Description = %q/%q", req.Preview, req.Description)
	}
	if req.Purpose != "git-commit" || req.KeyFingerprint != fpr || req.TimeoutSec != 5 {
		t.Fatalf("要求の共通項目が壊れています: %+v", req)
	}
	if req.ClientProcess != "git" || req.ClientUser != "alice" || req.ClientArgv != "git commit" {
		t.Fatalf("Origin が伝わっていません: %+v", req)
	}
	if ft.gets != 2 || ft.posts != 1 {
		t.Fatalf("gets=%d posts=%d", ft.gets, ft.posts)
	}
}

func TestRequestSignatureTokenSendsLargeData(t *testing.T) {
	ft := &fakeTransport{statuses: []string{"signed"}, signer: "token"}
	data := make([]byte, smallDataLimit+1)
	for i := range data {
		data[i] = byte(i * 17)
	}
	if _, err := RequestSignature(context.Background(), ft, SignInput{
		Purpose: "makepkg", Description: "large token", Fingerprint: "0123456789ABCDEF0123456789ABCDEF01234567",
		Data: data, Timeout: time.Second,
	}); err != nil {
		t.Fatal(err)
	}
	req := ft.lastCreate
	if req == nil || req.Mode != rgaproto.SignModeData {
		t.Fatalf("token は大きいデータも data モードで送る: %+v", req)
	}
	if want := base64.StdEncoding.EncodeToString(data); req.DataB64 != want {
		t.Fatalf("DataB64 が全データではありません: len=%d want=%d", len(req.DataB64), len(want))
	}
	if req.DigestB64 != "" || req.SigMetaB64 != "" {
		t.Fatalf("token では digest/sigMeta を作らない: %+v", req)
	}
}

func TestRequestSignatureTokenRejectsEmptySignature(t *testing.T) {
	ft := &fakeTransport{
		statuses:      []string{"signed"},
		signer:        "token",
		hasArmoredSig: true,
		armoredSig:    "",
		sigB64:        base64.StdEncoding.EncodeToString(make([]byte, 64)),
	}
	_, err := RequestSignature(context.Background(), ft, SignInput{
		Purpose: "x", Description: "x", Fingerprint: "0123456789ABCDEF0123456789ABCDEF01234567",
		Data: []byte("x"), Timeout: time.Second,
	})
	if err == nil || !contains(err.Error(), "署名が空") {
		t.Fatalf("token で armored 署名が空ならエラーにすべきです: %v", err)
	}
}

func TestRequestSignatureVaultUsesDigestMode(t *testing.T) {
	fpr := "0123456789ABCDEF0123456789ABCDEF01234567"
	data := []byte("hello vault")
	sum := sha256.Sum256(data)
	cases := []struct {
		name   string
		signer string
		keyErr error
	}{
		{name: "signer なし"},
		{name: "signer vault", signer: "vault"},
		{name: "lookup エラー", keyErr: errors.New("not found")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ft := &fakeTransport{
				statuses: []string{"pending", "signed"},
				signer:   tc.signer,
				keyErr:   tc.keyErr,
			}
			if _, err := RequestSignature(context.Background(), ft, SignInput{
				Purpose: "git-commit", Description: "vault test", Fingerprint: fpr,
				Data: data, Timeout: time.Second,
			}); err != nil {
				t.Fatal(err)
			}
			req := ft.lastCreate
			if req == nil {
				t.Fatal("CreateSignRequest が送られていません")
			}
			if req.Mode != rgaproto.SignModeDigest {
				t.Fatalf("Mode = %q, want %q", req.Mode, rgaproto.SignModeDigest)
			}
			if req.DigestB64 == "" || req.SigMetaB64 == "" {
				t.Fatalf("digest と sigMeta が必要です: %+v", req)
			}
			if req.DataB64 != base64.StdEncoding.EncodeToString(data) {
				t.Fatalf("小さいデータは同梱する: %+v", req)
			}
			if req.DataSHA256 != hex.EncodeToString(sum[:]) || req.DataSize != len(data) {
				t.Fatalf("DataSHA256/DataSize が正しくありません: %+v", req)
			}
		})
	}
}
