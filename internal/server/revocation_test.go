package server

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"io"
	"os"
	"strings"
	"testing"
)

func certFingerprintSHA256(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		t.Fatalf("%s は PEM ではありません", path)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(cert.Raw)
	return strings.ToUpper(hex.EncodeToString(sum[:]))
}

func TestRevokedClientCertificateIsRejected(t *testing.T) {
	h := newTestServerWith(t, func(cfg *Config, clientCert string) {
		cfg.RevokedClientFingerprints = map[string]struct{}{
			certFingerprintSHA256(t, clientCert): {},
		}
	})
	if _, err := h.mtlsClient(t).Get(h.clientURL("/healthz")); err == nil {
		t.Fatal("失効したクライアント証明書で接続できました")
	}
}

func TestUnrevokedClientCertificateIsAccepted(t *testing.T) {
	h := newTestServerWith(t, func(cfg *Config, _ string) {
		cfg.RevokedClientFingerprints = map[string]struct{}{
			strings.Repeat("A", 64): {},
		}
	})
	resp, err := h.mtlsClient(t).Get(h.clientURL("/healthz"))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	_, _ = io.ReadAll(resp.Body)
	if resp.StatusCode != 200 {
		t.Fatalf("status=%d", resp.StatusCode)
	}
}

func TestParseFingerprints(t *testing.T) {
	plain := strings.Repeat("ab", 32)
	var colon strings.Builder
	for i := 0; i < len(plain); i += 2 {
		if i > 0 {
			colon.WriteByte(':')
		}
		colon.WriteString(plain[i : i+2])
	}
	got, err := parseFingerprints(colon.String() + ", " + strings.Repeat("CD", 32))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("len=%d", len(got))
	}
	if _, ok := got[strings.ToUpper(plain)]; !ok {
		t.Fatalf("コロン付き fingerprint が正規化されていません: %v", got)
	}
	if _, ok := got[strings.Repeat("CD", 32)]; !ok {
		t.Fatalf("2 つ目の fingerprint がありません: %v", got)
	}
	if got, err := parseFingerprints(""); err != nil || got != nil {
		t.Fatalf("空は nil であるべきです: got=%v err=%v", got, err)
	}
	for _, v := range []string{"abc", strings.Repeat("zz", 32)} {
		if _, err := parseFingerprints(v); err == nil {
			t.Fatalf("不正な fingerprint %q が通りました", v)
		}
	}
}

func TestLoadReadsRevokedFingerprints(t *testing.T) {
	t.Setenv("RGA_ORIGIN", "https://example.test")
	t.Setenv("RGA_RPID", "example.test")
	t.Setenv("RGA_TLS_CERT", "/tmp/server.pem")
	t.Setenv("RGA_TLS_KEY", "/tmp/server.key")
	t.Setenv("RGA_TLS_CA", "/tmp/ca.pem")
	t.Setenv("RGA_VAPID_PUBLIC", "pub")
	t.Setenv("RGA_VAPID_PRIVATE", "priv")
	t.Setenv("RGA_BOOTSTRAP_TOKEN", "token")
	t.Setenv("RGA_REVOKED_CLIENT_FPS", strings.Repeat("ab", 32))
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := cfg.RevokedClientFingerprints[strings.Repeat("AB", 32)]; !ok {
		t.Fatalf("fingerprint が読み込まれていません: %v", cfg.RevokedClientFingerprints)
	}
}
